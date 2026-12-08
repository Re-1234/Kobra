"""Agente Offuscatore con feedback correttivo specifico per singolo payload.

Le trasformazioni sono richieste a un LLM, una tecnica per chiamata.
La validazione locale controlla forma HTML e indicatori delle tecniche; non
certifica equivalenza semantica, esecuzione nel browser o superamento di filtri.
"""

from __future__ import annotations

import html
import json
import logging
import re
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional
from urllib.parse import unquote

import requests

from Models import GenerationResult, ObfuscatedPayload, ObfuscationResult, PayloadCandidate
from Offuscatore.techinique_planner import (
    TECHNIQUES,
    TECHNIQUE_APPLICATION_ORDER,
    build_technique_plan,
    normalise_technique_name,
)
from Generatore.sql_validator import SQLiValidator

logger = logging.getLogger(__name__)


@dataclass
class ObfuscatorAgentConfig:
    ollama_host: str = "http://localhost:11434"
    model: str = "llama3.2"
    temperature: float = 0.4
    top_p: float = 0.9
    max_retries: int = 5          # era 3: più margine per correggersi col feedback
    retry_backoff_seconds: float = 2.0
    request_timeout_seconds: int = 180
    output_dir: str = "output/obfuscated_payloads"
    save_json: bool = False
    retry_on_technique_mismatch: bool = True

# ------------------------- parsing HTML statico -----------------------------

@dataclass(frozen=True)
class _Attribute:
    name: str
    value: Optional[str]


@dataclass(frozen=True)
class _Tag:
    name: str
    closing: bool
    attributes: tuple[_Attribute, ...]


_VOID_ELEMENTS = {
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link",
    "meta", "param", "source", "track", "wbr",
}
_ATTR_NAME_RE = re.compile(r"[A-Za-z_:][A-Za-z0-9:._-]*\Z")
_TAG_NAME_RE = re.compile(r"[A-Za-z][A-Za-z0-9:-]*\Z")
_ENCODING_RE = re.compile(
    r"(?:&#(?:x[0-9a-f]+|[0-9]+);|&(?:lt|gt|quot|apos|amp);|%[0-9a-f]{2}|\\u[0-9a-f]{4})",
    re.IGNORECASE,
)

_SQL_KEYWORDS = (
    "select", "union", "where", "and", "or", "from", "insert", "update",
    "delete", "drop", "null", "order", "by", "group", "having", "limit",
)
_SQL_KEYWORD_RE = re.compile(
    r"\b(" + "|".join(_SQL_KEYWORDS) + r")\b", re.IGNORECASE
)


def _sql_keyword_case_changed(original: str, transformed: str) -> bool:
    """Rileva case-mixing sulle parole chiave SQL (non HTML).

    Confronta posizione per posizione lo spelling delle keyword trovate
    nell'originale con quelle trovate nel trasformato: se il numero di
    occorrenze combacia e almeno una coppia ha stesso testo normalizzato
    ma spelling diverso, il case-mixing è considerato rilevato.
    """
    old_spelling = [m.group(0) for m in _SQL_KEYWORD_RE.finditer(original)]
    new_spelling = [m.group(0) for m in _SQL_KEYWORD_RE.finditer(transformed)]
    if len(old_spelling) != len(new_spelling) or not old_spelling:
        return False
    return any(
        old != new and old.lower() == new.lower()
        for old, new in zip(old_spelling, new_spelling)
    )




def _apply_sql_keyword_case_mix(value: str) -> str:
    """Cambia soltanto il case delle keyword SQL note; non tocca valori/identificatori."""
    def replace(match: re.Match[str]) -> str:
        token = match.group(0)
        return token.lower() if token.isupper() else token.upper()

    return _SQL_KEYWORD_RE.sub(replace, value)


def _has_malformed_escape_sequences(transformed: str) -> bool:
    """Rileva sequenze di escape 'simili' ma sintatticamente rotte, come
    '\\u' non seguito da 4 cifre esadecimali o '&' non seguito da un'entità
    valida: sintomo di un encoding applicato male dal modello (es. il
    modello scrive "\\uvalore" invece di un vero escape Unicode).
    """
    # Backslash-u seguito da qualcosa che non sono 4 cifre hex.
    if re.search(r"\\u(?![0-9a-f]{4})", transformed, re.IGNORECASE):
        return True
    # '&' seguito da testo che non forma un'entità HTML valida.
    if re.search(r"&(?!#?\w+;)\S*", transformed):
        return True
    return False


def _decode_backslash_u(value: str) -> str:
    """Decodifica sequenze \\uXXXX in stile Python/JS.

    html.unescape() decodifica solo entita' HTML (&lt;, &#60;, ...) e
    urllib.unquote() decodifica solo percent-encoding (%XX): nessuno dei
    due gestisce la sintassi di escape Unicode \\uXXXX che il modello a
    volte usa come "encoding". Senza questa funzione, _decode_common_encodings
    lasciava la sequenza \\uXXXX cosi' com'e' nel testo "decodificato", e il
    confronto a token in _encoding_preserves_content continuava a trovare
    una sovrapposizione sufficiente con l'originale anche quando il
    contenuto reale (es. un numero o una parola chiave SQL) era stato
    sostituito da un carattere a caso.
    """
    def _replace(match: re.Match[str]) -> str:
        try:
            return chr(int(match.group(1), 16))
        except ValueError:
            return match.group(0)

    return re.sub(r"\\u([0-9a-fA-F]{4})", _replace, value)


def _encoding_preserves_content(original: str, transformed: str, vuln_type: str = "xss") -> bool:
    """Verifica che l'encoding sia sintatticamente valido E che il contenuto
    decodificato somigli ancora all'originale (non sia testo rotto o inventato).

    Tre controlli distinti, tutti necessari:
    1) le sequenze di escape presenti devono essere sintatticamente corrette
       (non basta "sembrare" un escape: \\uvalore non è un escape Unicode valido);
    2) \\uXXXX ha significato solo in un contesto JavaScript/HTML (e' li' che
       un motore lo interpreta come carattere); in SQL o in una shell questa
       sintassi non esiste, quindi se vuln_type non e' xss viene rifiutata a
       prescindere da quanto il resto del testo somigli all'originale - senza
       questo controllo un token critico (es. un letterale esadecimale 0x7e)
       puo' essere sostituito con \\uXXXX (sintatticamente senza senso in SQL)
       e passare comunque perche' il resto della frase rimane invariato;
    3) il contenuto, una volta decodificato, deve condividere la gran parte
       dei token (parole/numeri) con l'originale, altrimenti il modello ha
       prodotto testo scorrelato invece di codificare il payload reale.
    """
    if _has_malformed_escape_sequences(transformed):
        return False

    if vuln_type.lower() != "xss" and re.search(r"\\u[0-9a-fA-F]{4}", transformed):
        return False

    decoded = _decode_common_encodings(transformed)

    # Se l'originale inizia con un apice (il carattere di breakout che chiude
    # la stringa 'INPUT' del contesto SQL), quell'apice deve sopravvivere
    # come TIPO dopo la decodifica: un apice singolo trasformato in un apice
    # doppio (o viceversa) rompe l'injection anche se il resto del testo
    # resta identico, e il confronto a token sottostante non se ne accorge
    # perche' le virgolette non sono parole catturate da \\w+.
    original_stripped = original.lstrip()
    if original_stripped and original_stripped[0] in ("'", '"'):
        decoded_stripped = decoded.lstrip()
        if not decoded_stripped or decoded_stripped[0] != original_stripped[0]:
            return False
    norm_original = re.sub(r"\s+", " ", original.strip().lower())
    norm_decoded = re.sub(r"\s+", " ", decoded.strip().lower())
    original_tokens = set(re.findall(r"\w+", norm_original))
    decoded_tokens = set(re.findall(r"\w+", norm_decoded))
    if not original_tokens:
        return True
    overlap = len(original_tokens & decoded_tokens) / len(original_tokens)
    return overlap >= 0.6


def _decode_common_encodings(value: str) -> str:
    """Decodifica pochi livelli per l'analisi; non modifica il payload esportato.

    Include ora anche la decodifica di \\uXXXX (vedi _decode_backslash_u),
    oltre a HTML entity encoding e percent-encoding: senza di essa un
    payload come "\\u0021" veniva confrontato ancora come testo letterale
    "\\u0021" invece che come "!", falsando il controllo di coerenza.
    """
    current = value
    for _ in range(2):
        decoded = unquote(html.unescape(_decode_backslash_u(current)))
        if decoded == current:
            break
        current = decoded
    return current


def _scan_html(value: str) -> list[_Tag]:
    """Scanner HTML conservativo per frammenti: segnala nomi/attributi malformati.

    Non è un parser HTML5 completo. È intenzionalmente usato come controllo
    statico preliminare, non come prova di come ogni browser costruirà il DOM.
    """
    tags: list[_Tag] = []
    i = 0
    length = len(value)

    while i < length:
        start = value.find("<", i)
        if start < 0:
            break

        if value.startswith("<!--", start):
            end_comment = value.find("-->", start + 4)
            if end_comment < 0:
                raise ValueError("Commento HTML non chiuso")
            i = end_comment + 3
            continue

        # Doctype, dichiarazioni e processing instructions non sono tag normali.
        if start + 1 < length and value[start + 1] in "!?":
            end_decl = value.find(">", start + 2)
            if end_decl < 0:
                raise ValueError("Dichiarazione HTML non chiusa")
            i = end_decl + 1
            continue

        j = start + 1
        closing = False
        if j < length and value[j] == "/":
            closing = True
            j += 1

        name_start = j
        while j < length and not value[j].isspace() and value[j] not in "/>":
            if value[j] == "<":
                raise ValueError("Carattere '<' inatteso dentro il nome di un tag")
            j += 1
        raw_name = value[name_start:j]
        if not raw_name:
            # Un '<' testuale non seguito da un tag può appartenere al testo.
            i = start + 1
            continue
        if not _TAG_NAME_RE.fullmatch(raw_name):
            raise ValueError(
                f"Nome del tag HTML non valido: {raw_name!r}. "
                "Controlla spazi tra nome del tag e attributi e non alterare il nome."
            )

        tag_name = raw_name.lower()
        attrs: list[_Attribute] = []

        if closing:
            while j < length and value[j].isspace():
                j += 1
            if j >= length or value[j] != ">":
                raise ValueError(f"Tag di chiusura </{raw_name}> con contenuto inatteso")
            i = j + 1
            tags.append(_Tag(tag_name, True, ()))
            continue

        # Attributi di un tag di apertura.
        tag_closed = False
        while j < length:
            while j < length and value[j].isspace():
                j += 1
            if j >= length:
                break
            if value[j] == ">":
                j += 1
                tag_closed = True
                break
            if value[j] == "/" and j + 1 < length and value[j + 1] == ">":
                j += 2
                tag_closed = True
                break

            attr_start = j
            while j < length and not value[j].isspace() and value[j] not in "=/>":
                if value[j] in "<>\"'`":
                    raise ValueError(
                        f"Carattere non valido nel nome di un attributo del tag <{tag_name}>"
                    )
                j += 1
            attr_name = value[attr_start:j]
            if not attr_name or not _ATTR_NAME_RE.fullmatch(attr_name):
                raise ValueError(
                    f"Nome di attributo non valido nel tag <{tag_name}>: {attr_name!r}"
                )

            while j < length and value[j].isspace():
                j += 1
            attr_value: Optional[str] = None
            if j < length and value[j] == "=":
                j += 1
                while j < length and value[j].isspace():
                    j += 1
                if j >= length:
                    raise ValueError(f"Valore mancante per l'attributo {attr_name!r}")

                if value[j] in "\"'":
                    quote = value[j]
                    j += 1
                    value_start = j
                    end_quote = value.find(quote, j)
                    if end_quote < 0:
                        raise ValueError(f"Virgoletta non chiusa nell'attributo {attr_name!r}")
                    attr_value = value[value_start:end_quote]
                    j = end_quote + 1
                else:
                    value_start = j
                    while j < length and not value[j].isspace() and value[j] != ">":
                        if value[j] in "<\"'`=":
                            raise ValueError(
                                f"Valore non quotato non valido per l'attributo {attr_name!r}: "
                                f"contiene {value[j]!r}. Un valore non quotato non può contenere "
                                "parentesi angolari, virgolette, backtick o '='."
                            )
                        j += 1
                    attr_value = value[value_start:j]
                    if not attr_value:
                        raise ValueError(f"Valore vuoto/non valido per l'attributo {attr_name!r}")

            attrs.append(_Attribute(attr_name.lower(), attr_value))

        if not tag_closed:
            raise ValueError(f"Tag <{tag_name}> non terminato con '>'")

        tags.append(_Tag(tag_name, False, tuple(attrs)))
        i = j

        # Evita di interpretare operatori '<' nel codice JS interno a <script> come tag HTML.
        if tag_name == "script":
            close_match = re.search(r"</\s*script\s*>", value[i:], re.IGNORECASE)
            if close_match:
                close_start = i + close_match.start()
                close_end = i + close_match.end()
                tags.append(_Tag("script", True, ()))
                i = close_end

    return tags


def _extract_js_fragments(value: str) -> list[str]:
    """Estrae valori di event handler e contenuti script per controlli euristici."""
    decoded = _decode_common_encodings(value)
    fragments: list[str] = []
    for match in re.finditer(
        r"\bon[a-z][a-z0-9_-]*\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))",
        decoded,
        re.IGNORECASE,
    ):
        fragments.append(next((part for part in match.groups() if part is not None), ""))
    fragments.extend(
        match.group(1)
        for match in re.finditer(r"<\s*script\b[^>]*>(.*?)</\s*script\s*>", decoded, re.IGNORECASE | re.DOTALL)
    )
    return fragments


def _strip_js_strings_and_comments(source: str) -> str:
    source = re.sub(r"/\*.*?\*/|//[^\r\n]*", " ", source, flags=re.DOTALL)
    source = re.sub(r"(['\"`])(?:\\.|(?!\1).)*\1", " ", source)
    return source


def _case_changed_js_identifier(original: str, transformed: str) -> Optional[tuple[str, str]]:
    """Rileva cambi di maiuscole in identificatori JS allineati (case-sensitive)."""
    old_fragments = _extract_js_fragments(original)
    new_fragments = _extract_js_fragments(transformed)
    for old_code, new_code in zip(old_fragments, new_fragments):
        old_tokens = re.findall(r"\b[A-Za-z_$][A-Za-z0-9_$]*\b", _strip_js_strings_and_comments(old_code))
        new_tokens = re.findall(r"\b[A-Za-z_$][A-Za-z0-9_$]*\b", _strip_js_strings_and_comments(new_code))
        if len(old_tokens) != len(new_tokens):
            continue
        for old, new in zip(old_tokens, new_tokens):
            if old != new and old.casefold() == new.casefold():
                return old, new
    return None


def _detect_techniques(original: str, transformed: str, vuln_type: str = "xss") -> list[str]:
    """Rileva indicatori conservativi; case-mixing vale per nomi tag/attributi
    (XSS) oppure per parole chiave SQL (SQLi e altre vulnerabilità non-HTML).
    Il rilevamento resta euristico.

    La funzione non usa la label fornita dall'LLM: le tecniche riportate sono
    calcolate localmente.
    """
    detected: set[str] = set()
    old_decoded = _decode_common_encodings(original)
    new_decoded = _decode_common_encodings(transformed)

    # Encoding: non basta che ci siano più sequenze codificate, il contenuto
    # decodificato deve ancora corrispondere (con tolleranza) all'originale,
    # altrimenti un payload "incoerente ma codificato" verrebbe accettato.
    if len(_ENCODING_RE.findall(transformed)) > len(_ENCODING_RE.findall(original)):
        if _encoding_preserves_content(original, transformed, vuln_type):
            detected.add("encoding")

    is_xss = vuln_type.lower() == "xss"

    if is_xss:
        old_js = "\n".join(_extract_js_fragments(original))
        new_js = "\n".join(_extract_js_fragments(transformed))
        if new_js.count("`") > old_js.count("`"):
            detected.add("template-literal")
        if new_js.count("+") > old_js.count("+"):
            detected.add("concatenation")

        try:
            old_tags = _scan_html(old_decoded)
            new_tags = _scan_html(new_decoded)
        except ValueError:
            old_tags, new_tags = [], []

        if _has_html_identifier_case_change(old_decoded, new_decoded):
            detected.add("case-mixing")

        old_names = [tag.name for tag in old_tags if not tag.closing]
        new_names = [tag.name for tag in new_tags if not tag.closing]
        old_has_script = "script" in old_names
        new_has_non_script_event_tag = any(
            not tag.closing and tag.name != "script" and any(attr.name.startswith("on") for attr in tag.attributes)
            for tag in new_tags
        )
        if old_has_script and "script" not in new_names and new_has_non_script_event_tag:
            detected.add("attribute-usage")
    else:
        # Per SQLi (e in generale per vulnerabilità non-HTML): niente parsing
        # HTML, niente template-literal/concatenation JS. Solo case-mixing
        # sulle keyword SQL ha senso qui.
        if _sql_keyword_case_changed(original, transformed):
            detected.add("case-mixing")

    return [name for name in TECHNIQUES if name in detected]


def _has_html_identifier_case_change(original_decoded: str, transformed_decoded: str) -> bool:
    """Confronta spelling di tag/attributi per posizione, ignorando i valori."""
    def extract(source: str) -> list[tuple[str, list[str]]]:
        items: list[tuple[str, list[str]]] = []
        # Parsing semplificato, usato solo per preservare lo spelling originale.
        tag_re = re.compile(r"<\s*(?![!/])([A-Za-z][A-Za-z0-9:-]*)([^<>]*?)>")
        attr_re = re.compile(r"(?:^|\s)([A-Za-z_:][A-Za-z0-9:._-]*)\s*(?:=|(?=\s|$))")
        for match in tag_re.finditer(source):
            tag_name = match.group(1)
            tail = match.group(2)
            attrs = [m.group(1) for m in attr_re.finditer(tail)]
            items.append((tag_name, attrs))
        return items

    old_items = extract(original_decoded)
    new_items = extract(transformed_decoded)
    for (old_tag, old_attrs), (new_tag, new_attrs) in zip(old_items, new_items):
        if old_tag.lower() == new_tag.lower() and old_tag != new_tag:
            return True
        old_by_lower = {name.lower(): name for name in old_attrs}
        new_by_lower = {name.lower(): name for name in new_attrs}
        for normalized in old_by_lower.keys() & new_by_lower.keys():
            if old_by_lower[normalized] != new_by_lower[normalized]:
                return True
    return False


def _validate_payload_shape(
    payload: str,
    original: str,
    vuln_type: str,
    dbms: str = "unknown",
    context_hint: str = "",
    query_template: str = "",
) -> None:
    if not isinstance(payload, str) or not payload.strip():
        raise ValueError("Il payload restituito è vuoto o non testuale")
    if payload.strip() == original.strip():
        raise ValueError("Payload restituito senza trasformazioni")

    if vuln_type.lower() == "xss":
        decoded = _decode_common_encodings(payload)
        # Esempio: <input value=<script>... è errato perché '<' compare in un
        # valore di attributo non quotato. Lo scanner fornisce il dettaglio.
        try:
            _scan_html(decoded)
        except ValueError as exc:
            raise ValueError(f"Markup HTML non valido: {exc}") from exc

        js_case_error = _case_changed_js_identifier(original, payload)
        if js_case_error:
            old_identifier, new_identifier = js_case_error
            raise ValueError(
                f"Identificatore JavaScript {old_identifier!r} modificato in {new_identifier!r}: "
                "JavaScript distingue maiuscole e minuscole. Non cambiare il case degli "
                "identificatori JavaScript; limita il case-mixing ai nomi HTML."
            )

        # Il controllo di bilanciamento delle virgolette riguarda il frammento
        # XSS/HTML restituito: per SQLi le virgolette del raw possono dipendere
        # dalla query esterna e non devono essere valutate isolatamente.
        for quote in ("'", '"'):
            unescaped_count = len(re.findall(rf"(?<!\\){re.escape(quote)}", payload))
            if unescaped_count % 2:
                raise ValueError(f"Virgolette {quote} non bilanciate: possibile output troncato")

    elif vuln_type.lower() in {"sqli", "sql-injection", "sql_injection"}:
        decoded = _decode_common_encodings(payload)
        assessment = SQLiValidator().validate_payload(
            payload_id="obfuscated",
            value=decoded,
            dbms=dbms,
            context_hint=context_hint,
            query_template=query_template,
        )
        if not assessment.accepted:
            raise ValueError(
                "La variante SQLi non supera i controlli statici: "
                + " | ".join(assessment.issues)
            )


def _technique_feedback(
    original: str,
    previous_output: str,
    technique: str,
    detected: list[str],
    validation_error: str,
) -> str:
    """Restituisce un messaggio diagnostico mirato per la tecnica richiesta."""
    guidance = {
        "case-mixing": (
            "La trasformazione richiesta deve essere riconoscibile nei nomi di tag o attributi HTML "
            "(per XSS) oppure nelle parole chiave SQL come SELECT/UNION/WHERE (per SQLi). "
            "Non modificare valori come href/src, numeri o identificatori JavaScript: JavaScript è case-sensitive."
        ),
        "encoding": (
            "Il validatore non ha rilevato una codifica aggiunta rispetto all'input, oppure la codifica "
            "presenta sequenze di escape sintatticamente non valide (es. '\\u' non seguito da 4 cifre "
            "esadecimali, oppure '&' non seguito da un'entità HTML valida), oppure il contenuto "
            "decodificato non corrisponde più al valore originale (es. numeri o parole chiave sostituiti "
            "da caratteri inventati). Mantieni il frammento completo e applica una codifica sintatticamente "
            "corretta e REVERSIBILE, senza troncare, inventare o corrompere il contenuto."
        ),
        "attribute-usage": (
            "La trasformazione non è stata riconosciuta come cambio strutturale rispetto all'input. "
            "Non limitarti a rinominare la tecnica: mantieni un HTML ben formato e non inventare attributi/tag."
        ),
        "template-literal": (
            "Non è stato rilevato un template literal nel frammento JavaScript. "
            "Non inserire backtick in testo HTML o in attributi non-JavaScript."
        ),
        "concatenation": (
            "Non è stata rilevata una concatenazione aggiunta nel frammento JavaScript. "
            "Non aggiungere il carattere '+' fuori da un'espressione JavaScript."
        ),
    }
    explanation = guidance.get(technique, "La tecnica richiesta non è stata riconosciuta dal validatore.")
    detected_text = ", ".join(detected) if detected else "nessuna"
    return (
        f"Validazione fallita per l'ID corrente. Tecnica richiesta: {technique}. "
        f"Tecniche rilevate finora: {detected_text}. Errore specifico: {validation_error}. "
        f"Diagnostica per questa tecnica: {explanation} "
        "Correggi soltanto il campo obfuscated dell'elemento corrente. Conserva l'ID originale, "
        "non cambiare il contenuto non necessario e non dichiarare una tecnica non applicata. "
        "Restituisci esclusivamente il JSON nel formato già richiesto dal messaggio iniziale. "
        f"Payload di partenza: {original}. Ultimo output da correggere: {previous_output}."
    )


def _extract_obfuscated_value(raw_output: str, payload_id: str) -> str:
    try:
        parsed = json.loads(raw_output)
        values = parsed.get("obfuscated", [])
        for item in values:
            if isinstance(item, dict) and str(item.get("original_id", "")) == payload_id:
                value = item.get("obfuscated", "")
                return value if isinstance(value, str) else repr(value)
    except (ValueError, TypeError, AttributeError):
        pass
    return "(output non estraibile dal JSON ricevuto)"


class ObfuscatorAgent:
    def __init__(
        self,
        config: ObfuscatorAgentConfig,
        prompt_builder: Callable[[list[PayloadCandidate], Optional[str]], list[dict]],
    ):
        if config.max_retries < 1:
            raise ValueError("max_retries deve essere almeno 1")
        self.config = config
        self.prompt_builder = prompt_builder
        self._last_raw_output = ""
        Path(self.config.output_dir).mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _append_correction(
        messages: list[dict],
        raw_output: str,
        original_payload: str,
        previous_output: str,
        payload_id: str,
        reason: str,
        technique: str,
        detected: Optional[list[str]] = None,
    ) -> list[dict]:
        corrected = [dict(message) for message in messages]
        if raw_output:
            corrected.append({"role": "assistant", "content": raw_output})
        feedback = _technique_feedback(
            original_payload,
            previous_output,
            technique,
            detected or [],
            reason,
        )
        feedback += f"\nID da mantenere esattamente: {payload_id}."
        corrected.append({"role": "user", "content": feedback})
        return corrected

    def obfuscate(
        self,
        generation_result: GenerationResult,
        technique_hint: Optional[str] = None,
    ) -> ObfuscationResult:
        """Applica una singola tecnica a un singolo payload, con feedback correttivo."""
        if len(generation_result.payloads) != 1:
            raise ValueError("obfuscate() richiede un solo payload; usare obfuscate_each() per un lotto")

        requested = self._parse_technique_hint(technique_hint)
        if len(requested) != 1:
            raise ValueError("obfuscate() richiede esattamente una tecnica per chiamata")

        payload = generation_result.payloads[0]
        technique = requested[0]
        vuln_type = generation_result.vuln_type
        messages = self.prompt_builder(generation_result.payloads, technique)
        last_error: Optional[Exception] = None

        for attempt in range(1, self.config.max_retries + 1):
            raw_output = ""
            try:
                raw_output = self._call_ollama(messages)
                self._last_raw_output = raw_output
                result = self._parse_output(raw_output, generation_result, requested)
                item = result.items[0]
                if item.technique_plausibile is not True:
                    details = (
                        f"tecnica richiesta={technique}; tecniche rilevate="
                        f"{item.techniques_detected}; non rilevate={item.techniques_failed}"
                    )
                    raise ValueError(details)

                if self.config.save_json:
                    self._persist(result)
                logger.info(
                    "Tecnica applicata e verificata euristicamente: payload=%s tecnica=%s tentativo=%d",
                    payload.id,
                    technique,
                    attempt,
                )
                return result

            except (ValueError, json.JSONDecodeError) as exc:
                last_error = exc
                previous_output = _extract_obfuscated_value(raw_output, payload.id) if raw_output else "(nessuna risposta ricevuta)"
                detected_now = _detect_techniques(payload.raw, previous_output, vuln_type) if raw_output else []
                logger.warning(
                    "Tentativo %d/%d non superato per payload=%s tecnica=%s: %s",
                    attempt,
                    self.config.max_retries,
                    payload.id,
                    technique,
                    exc,
                )
                if attempt < self.config.max_retries and self.config.retry_on_technique_mismatch:
                    messages = self._append_correction(
                        messages=messages,
                        raw_output=raw_output,
                        original_payload=payload.raw,
                        previous_output=previous_output,
                        payload_id=payload.id,
                        reason=str(exc),
                        technique=technique,
                        detected=detected_now,
                    )
                    time.sleep(self.config.retry_backoff_seconds * attempt)

            except requests.RequestException as exc:
                last_error = exc
                logger.warning(
                    "Tentativo %d/%d fallito (errore Ollama) per payload=%s tecnica=%s: %s",
                    attempt,
                    self.config.max_retries,
                    payload.id,
                    technique,
                    exc,
                )
                if attempt < self.config.max_retries:
                    time.sleep(self.config.retry_backoff_seconds * attempt)

        raise RuntimeError(
            f"Tecnica {technique!r} non applicata dopo {self.config.max_retries} tentativi "
            f"per payload={payload.id}"
        ) from last_error

    def _parse_technique_hint(self, technique_hint: Optional[str]) -> list[str]:
        if not technique_hint:
            return []
        parts = re.split(r"\s*[;|]\s*", technique_hint)
        result: list[str] = []
        for part in parts:
            if not part.strip():
                continue
            canonical = normalise_technique_name(part)
            if canonical not in result:
                result.append(canonical)
        return result

    def obfuscate_each(
        self,
        generation_result: GenerationResult,
        technique_hint: Optional[str] = None,
        technique_plan: Optional[dict[str, list[str]]] = None,
        plan_seed: Optional[int] = None,
    ) -> ObfuscationResult:
        if not generation_result.payloads:
            raise ValueError("generation_result non contiene payload da offuscare")

        vuln_type = generation_result.vuln_type

        if technique_plan is None:
            if technique_hint:
                manual = self._parse_technique_hint(technique_hint)
                if not manual:
                    raise ValueError(f"technique_hint non riconosciuto: {technique_hint!r}")
                technique_plan = {payload.id: list(manual) for payload in generation_result.payloads}
            else:
                technique_plan = build_technique_plan(
                    generation_result.payloads,
                    seed=plan_seed,
                    vuln_type=vuln_type,
                )

        valid_ids = {payload.id for payload in generation_result.payloads}
        unknown_ids = set(technique_plan) - valid_ids
        if unknown_ids:
            raise ValueError(f"Il piano contiene ID non presenti nella generazione: {sorted(unknown_ids)}")

        all_items: list[ObfuscatedPayload] = []
        raw_outputs: list[str] = []
        skipped_payloads: list[str] = []
        failure_reasons: dict[str, str] = {}

        for payload in generation_result.payloads:
            artifact_type = getattr(payload, "artifact_type", "input_value")
            if artifact_type == "sql_statement":
                skipped_payloads.append(payload.id)
                failure_reasons[payload.id] = (
                    "template applicativo parametrizzato: non si applica offuscamento al codice SQL sicuro."
                )
                continue

            requested: list[str] = []
            for name in technique_plan.get(payload.id, []):
                canonical = normalise_technique_name(name)
                if canonical not in requested and canonical in TECHNIQUES:
                    requested.append(canonical)
            requested = [name for name in TECHNIQUES if name in requested]

            if not requested:
                skipped_payloads.append(payload.id)
                failure_reasons[payload.id] = "nessuna tecnica candidata/applicabile assegnata"
                logger.warning("Payload %s saltato: piano senza tecniche", payload.id)
                continue

            sequence = [name for name in TECHNIQUE_APPLICATION_ORDER if name in requested]

            if artifact_type == "sql_test_case":
                if "case-mixing" not in sequence:
                    skipped_payloads.append(payload.id)
                    failure_reasons[payload.id] = "nessuna trasformazione SQL sicura applicabile."
                    continue
                transformed = _apply_sql_keyword_case_mix(payload.raw)
                try:
                    _validate_payload_shape(
                        transformed, payload.raw, vuln_type, payload.dbms,
                        payload.context_hint,
                    )
                except ValueError as exc:
                    skipped_payloads.append(payload.id)
                    failure_reasons[payload.id] = f"validazione della variante SQL fallita: {exc}"
                    continue
                detected = _detect_techniques(payload.raw, transformed, vuln_type)
                failed = [name for name in requested if name not in detected]
                if transformed == payload.raw or failed:
                    skipped_payloads.append(payload.id)
                    failure_reasons[payload.id] = "case-mixing SQL non rilevato o nessuna modifica applicabile."
                    continue
                all_items.append(
                    ObfuscatedPayload(
                        original_id=payload.id, obfuscated=transformed,
                        technique="case-mixing", technique_plausibile=True,
                        techniques_requested=requested, techniques_detected=detected,
                        techniques_failed=[], dbms=payload.dbms,
                    )
                )
                continue

            current_text = payload.raw
            failed_steps: list[str] = []
            detected_after_steps: list[str] = []

            logger.info("Piano offuscamento payload=%s tecniche=%s (sequenziale)", payload.id, sequence)

            for technique in sequence:
                current_candidate = PayloadCandidate(
                    id=payload.id,
                    raw=current_text,
                    technique_hint=payload.technique_hint,
                    dbms=payload.dbms,
                    context_hint=payload.context_hint,
                    artifact_type=getattr(payload, "artifact_type", "input_value"),
                    metadata=dict(getattr(payload, "metadata", {}) or {}),
                )
                single_result = GenerationResult(
                    vuln_type=vuln_type,
                    context=generation_result.context,
                    payloads=[current_candidate],
                    model=generation_result.model,
                    temperature=generation_result.temperature,
                    dbms=payload.dbms,
                )
                try:
                    step_result = self.obfuscate(single_result, technique_hint=technique)
                    current_text = step_result.items[0].obfuscated
                    detected_after_steps = _detect_techniques(payload.raw, current_text, vuln_type)
                    if step_result.raw_model_output:
                        raw_outputs.append(step_result.raw_model_output)
                except RuntimeError as exc:
                    failed_steps.append(technique)
                    if self._last_raw_output:
                        raw_outputs.append(self._last_raw_output)
                    logger.warning(
                        "Passaggio non applicato: payload=%s tecnica=%s motivo=%s",
                        payload.id,
                        technique,
                        exc,
                    )

            if current_text.strip() == payload.raw.strip():
                skipped_payloads.append(payload.id)
                failure_reasons[payload.id] = (
                    "nessuna trasformazione riuscita; tecniche fallite: "
                    + (", ".join(failed_steps) if failed_steps else "nessuna")
                )
                logger.warning("Payload %s non esportato: %s", payload.id, failure_reasons[payload.id])
                continue

            detected_final = _detect_techniques(payload.raw, current_text, vuln_type)
            failed_final = [name for name in requested if name not in detected_final]
            all_items.append(
                ObfuscatedPayload(
                    original_id=payload.id,
                    obfuscated=current_text,
                    technique=" + ".join(detected_final),
                    technique_plausibile=not failed_final,
                    techniques_requested=requested,
                    techniques_detected=detected_final,
                    techniques_failed=failed_final,
                    dbms=payload.dbms,
                )
            )
            if failed_steps:
                failure_reasons[payload.id] = "passaggi non riusciti: " + ", ".join(failed_steps)

        result = ObfuscationResult(
            vuln_type=vuln_type,
            items=all_items,
            model=self.config.model,
            temperature=self.config.temperature,
            raw_model_output="\n---\n".join(raw_outputs),
            skipped_payloads=skipped_payloads,
            failure_reasons=failure_reasons,
        )
        if self.config.save_json:
            self._persist(result)
        return result

    def _call_ollama(self, messages: list[dict]) -> str:
        url = f"{self.config.ollama_host.rstrip('/')}/api/chat"
        body = {
            "model": self.config.model,
            "messages": messages,
            "stream": False,
            "format": "json",
            "options": {"temperature": self.config.temperature, "top_p": self.config.top_p},
        }
        response = requests.post(url, json=body, timeout=self.config.request_timeout_seconds)
        response.raise_for_status()
        data = response.json()
        try:
            return data["message"]["content"]
        except (KeyError, TypeError) as exc:
            raise ValueError("Risposta Ollama priva di message.content") from exc

    def _parse_output(
        self,
        raw_output: str,
        generation_result: GenerationResult,
        requested_techniques: Optional[list[str]] = None,
    ) -> ObfuscationResult:
        parsed = json.loads(raw_output)
        items_raw = parsed.get("obfuscated")
        if not isinstance(items_raw, list) or len(items_raw) != 1:
            raise ValueError("Il campo 'obfuscated' deve contenere esattamente un elemento")
        if len(generation_result.payloads) != 1:
            raise ValueError("Il parser dell'Offuscatore si aspetta un solo payload")

        original_payload = generation_result.payloads[0]
        valid_id = original_payload.id
        item = items_raw[0]
        if not isinstance(item, dict) or "original_id" not in item or "obfuscated" not in item:
            raise ValueError(f"Formato elemento non riconosciuto: {item!r}")
        if str(item["original_id"]) != valid_id:
            raise ValueError(
                f"original_id={item['original_id']!r} non corrisponde all'ID atteso {valid_id!r}"
            )

        obfuscated_text = item["obfuscated"]
        if not isinstance(obfuscated_text, str):
            raise ValueError("Il campo 'obfuscated' deve essere una stringa")
        _validate_payload_shape(
            obfuscated_text,
            original_payload.raw,
            generation_result.vuln_type,
            dbms=original_payload.dbms,
            context_hint=original_payload.context_hint,
            query_template=generation_result.context,
        )

        requested = requested_techniques or []
        detected = _detect_techniques(original_payload.raw, obfuscated_text, generation_result.vuln_type)
        failed = [name for name in requested if name not in detected]
        plausible: Optional[bool] = all(name in detected for name in requested) if requested else None

        return ObfuscationResult(
            vuln_type=generation_result.vuln_type,
            items=[
                ObfuscatedPayload(
                    original_id=valid_id,
                    obfuscated=obfuscated_text,
                    # La label viene dal rilevatore locale, non dalla label LLM.
                    technique=" + ".join(detected),
                    technique_plausibile=plausible,
                    techniques_requested=list(requested),
                    techniques_detected=detected,
                    techniques_failed=failed,
                    dbms=original_payload.dbms,
                )
            ],
            model=self.config.model,
            temperature=self.config.temperature,
            raw_model_output=raw_output,
        )

    def _persist(self, result: ObfuscationResult) -> None:
        filename = f"{result.vuln_type}_obfuscated_{uuid.uuid4().hex[:8]}.json"
        path = Path(self.config.output_dir) / filename
        with path.open("w", encoding="utf-8") as file:
            json.dump(result.to_dict(), file, ensure_ascii=False, indent=2)
        logger.info("Risultato salvato in %s (%d varianti)", path, len(result.items))

    def export_to_txt(self, result: ObfuscationResult, path: Optional[str] = None) -> Path:
        """Esporta un riepilogo; Orchestrator può usare result_report.py."""
        output_path = Path(path) if path else Path("output") / "risultato.txt"
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with output_path.open("w", encoding="utf-8") as file:
            for item in result.items:
                status = "OK" if item.technique_plausibile is True else "DA VERIFICARE"
                requested = ", ".join(item.techniques_requested) or "n/d"
                detected = ", ".join(item.techniques_detected) or "nessuna rilevata"
                failed = ", ".join(item.techniques_failed) or "nessuna"
                file.write(
                    f"# {item.original_id} | richieste: {requested} | rilevate: {detected} "
                    f"| non riconosciute: {failed} | {status}\n"
                )
                file.write(f"{item.obfuscated}\n\n")
            for payload_id in result.skipped_payloads:
                file.write(f"# {payload_id} | SALTATO: {result.failure_reasons.get(payload_id, 'motivo non disponibile')}\n\n")
        return output_path
