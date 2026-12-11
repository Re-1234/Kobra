"""Agente Offuscatore con feedback correttivo specifico per singolo payload.

Le trasformazioni sono richieste a un LLM, una tecnica per chiamata.
La validazione locale controlla forma HTML e indicatori delle tecniche; non
certifica equivalenza semantica, esecuzione nel browser o superamento di filtri.

Politica di scarto (configurabile):
- se una tecnica richiesta non viene applicata (failed_final non vuoto),
  il payload viene scartato e finisce in skipped_payloads;
- se la variante e' quasi identica a una gia' esportata, viene scartata.
Cosi' il report non mostra mai varianti "parziali" o duplicati mascherati.
"""

from __future__ import annotations

import html
import json
import logging
import random
import re
import time
from collections import Counter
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
    max_retries: int = 5          # tentativi per singola tecnica
    retry_backoff_seconds: float = 2.0
    request_timeout_seconds: int = 180
    output_dir: str = "output/obfuscated_payloads"
    save_json: bool = False
    retry_on_technique_mismatch: bool = True

    # --- Politica di scarto delle varianti ---
    # Se True, un payload la cui variante NON soddisfa TUTTE le tecniche
    # richieste viene scartato (skipped_payloads) invece di essere esportato
    # come "PARZIALE". Default False: meglio esportare una variante con ALMENO
    # una tecnica riuscita (es. solo case-mixing, se encoding non e' andato a
    # buon fine) piuttosto che buttare via l'intero payload — l'obiettivo e'
    # che ogni payload generato finisca con una qualche variante offuscata.
    skip_partial_variants: bool = False
    # Se True, un payload la cui variante e' troppo simile a una gia'
    # esportata viene scartato come near-duplicate.
    skip_near_duplicate_variants: bool = True
    # Soglia 0..1 per il confronto di similarita' tra varianti.
    variant_similarity_threshold: float = 0.85
    # Cicli esterni per riprovare, con il feedback degli errori, i passaggi mancanti.
    max_sequence_repair_cycles: int = 2

    def __post_init__(self) -> None:
        if self.max_retries < 1:
            raise ValueError("max_retries deve essere almeno 1")
        if self.max_sequence_repair_cycles < 0:
            raise ValueError("max_sequence_repair_cycles deve essere >= 0")
        if not 0.0 <= self.variant_similarity_threshold <= 1.0:
            raise ValueError("variant_similarity_threshold deve essere in [0, 1]")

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


def _has_malformed_escape_sequences(transformed: str) -> bool:
    """Rileva sequenze di escape 'simili' ma sintatticamente rotte."""
    if re.search(r"\\u(?![0-9a-f]{4})", transformed, re.IGNORECASE):
        return True
    if re.search(r"&(?!#?\w+;)\S*", transformed):
        return True
    return False


def _decode_backslash_u(value: str) -> str:
    """Decodifica sequenze \\uXXXX in stile Python/JS."""
    def _replace(match: re.Match[str]) -> str:
        try:
            return chr(int(match.group(1), 16))
        except ValueError:
            return match.group(0)

    return re.sub(r"\\u([0-9a-fA-F]{4})", _replace, value)


def _encoding_preserves_content(original: str, transformed: str, vuln_type: str = "xss") -> bool:
    """Verifica che l'encoding sia sintatticamente valido E che il contenuto
    decodificato somigli ancora all'originale (non sia testo rotto o inventato).
    """
    if _has_malformed_escape_sequences(transformed):
        return False

    if vuln_type.lower() != "xss" and re.search(r"\\u[0-9a-fA-F]{4}", transformed):
        return False

    decoded = _decode_common_encodings(transformed)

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
    if overlap < 0.6:
        return False

    # Il controllo sopra confronta le parole su TUTTO il tag (nome tag,
    # altri attributi come style/width/height...): con molti token HTML/CSS
    # di contorno, perdere SOLO il contenuto JS rilevante (es. "alert" e il
    # suo argomento) non fa scendere la sovrapposizione sotto soglia. Per
    # XSS, confronta anche SOLO il frammento JS (valore dell'event handler
    # o corpo dello <script>) isolato dal resto: e' li' che un errore del
    # modello (lettera sbagliata, argomento perso) va individuato, non
    # annegato tra decine di parole HTML/CSS irrilevanti.
    if vuln_type.lower() == "xss":
        original_fragments = _extract_js_fragments(original)
        transformed_fragments = _extract_js_fragments(transformed)
        for orig_fragment, new_fragment in zip(original_fragments, transformed_fragments):
            orig_fragment_tokens = set(re.findall(r"\w+", orig_fragment.lower()))
            new_fragment_tokens = set(re.findall(r"\w+", new_fragment.lower()))
            if not orig_fragment_tokens:
                continue
            fragment_overlap = (
                len(orig_fragment_tokens & new_fragment_tokens) / len(orig_fragment_tokens)
            )
            if fragment_overlap < 0.6:
                return False
            # Le parentesi di chiamata non devono mai sparire o aumentare:
            # perderle (es. "alert(5)" -> "alewat;") significa che
            # l'argomento o la sintassi della chiamata sono andati persi.
            if orig_fragment.count("(") != new_fragment.count("("):
                return False
            if orig_fragment.count(")") != new_fragment.count(")"):
                return False

    # Rileva una duplicazione strutturale: invece di SOSTITUIRE "alert" con
    # la sua forma codificata, il modello a volte lascia la chiamata
    # originale intatta e ne annida una seconda dentro, es.
    # `alert(&#x61;&#x6C;&#x65;&#x72;&#x74;(&#x31;))`, che decodificato
    # diventa `alert(alert(1))`: una chiamata annidata che cambia il
    # comportamento del payload, non lo stesso payload semplicemente
    # ricodificato. Il controllo per insieme di parole sopra non lo vede,
    # perche' "alert" e "1" sono comunque entrambi presenti. Un nome di
    # funzione seguito da una parentesi aperta e poi da se stesso non
    # comparirebbe mai in un payload XSS dimostrativo scritto correttamente.
    nested_call_re = re.compile(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\(\s*\1\b")
    if nested_call_re.search(decoded) and not nested_call_re.search(norm_original):
        return False

    return True


def _decode_common_encodings(value: str) -> str:
    """Decodifica pochi livelli per l'analisi; non modifica il payload esportato."""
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
    """
    detected: set[str] = set()
    old_decoded = _decode_common_encodings(original)
    new_decoded = _decode_common_encodings(transformed)
    is_xss = vuln_type.lower() == "xss"

    # Encoding: non basta che ci siano più sequenze codificate, il contenuto
    # decodificato deve ancora corrispondere (con tolleranza) all'originale.
    # Per XSS si richiedono almeno 2 sequenze codificate in più rispetto
    # all'originale: un solo carattere codificato (es. solo la "a" di "alert")
    # è un'evasione troppo debole per contare come tecnica applicata davvero,
    # ed era proprio la scorciatoia che LLM e fallback prendevano per passare
    # questo controllo nel modo più economico possibile.
    # Inoltre, se è XSS, il transformed DEVE ancora contenere almeno un tag
    # HTML reale (non codificato): altrimenti l'encoding ha rotto il markup
    # e il payload è inerte — non è "encoding", è un payload da bocciare.
    encoding_delta = len(_ENCODING_RE.findall(transformed)) - len(_ENCODING_RE.findall(original))
    min_encoding_delta = 2 if is_xss else 1
    if encoding_delta >= min_encoding_delta:
        if _encoding_preserves_content(original, transformed, vuln_type):
            if is_xss and not re.search(
                r"<\s*[a-z][a-z0-9:-]*\b", transformed, re.IGNORECASE
            ):
                pass
            else:
                detected.add("encoding")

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

    return [name for name in TECHNIQUES if name in detected]


def _has_html_identifier_case_change(original_decoded: str, transformed_decoded: str) -> bool:
    """Confronta spelling di tag/attributi per posizione, ignorando i valori."""
    def extract(source: str) -> list[tuple[str, list[str]]]:
        items: list[tuple[str, list[str]]] = []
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


def _js_call_identifiers(value: str) -> "Counter[str]":
    """Conta, sull'intero payload, le chiamate JavaScript (nome seguito da '(')
    nei frammenti JS (valori di event handler e corpi <script>), dopo decodifica
    e rimozione di stringhe/commenti. Serve a verificare che una trasformazione
    non abbia DISTRUTTO una chiamata: es. alert(1) -> !(1), dove '\\u0021'
    decodifica nel carattere '!' e 'alert' sparisce del tutto.
    """
    code = _strip_js_strings_and_comments("\n".join(_extract_js_fragments(value)))
    return Counter(re.findall(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\(", code))


def _js_string_char_alphabet(value: str) -> "Counter[str]":
    """Conta i caratteri contenuti nelle stringhe JS (tra apici o backtick) dei
    soli frammenti JavaScript. Serve a verificare che concatenation e
    template-literal non abbiano PERSO contenuto: es. 'KOBRA-XSS' -> 'KOBR'+'XSS',
    dove spariscono 'A' e '-'. Gli attributi HTML quotati (style="...") non sono
    frammenti JS e quindi non entrano nel conteggio (niente falsi positivi).
    """
    chars: "Counter[str]" = Counter()
    for fragment in _extract_js_fragments(value):
        for match in re.finditer(r"'([^']*)'|\"([^\"]*)\"|`([^`]*)`", fragment):
            literal = next((group for group in match.groups() if group is not None), "")
            chars.update(literal)
    return chars


def _xss_integrity_failure(original: str, transformed: str) -> Optional[str]:
    """Controllo di integrita' sull'INTERO payload, non tecnica-per-tecnica.

    I singoli passaggi validano solo la regione su cui agiscono; una regione
    lasciata intatta da un passaggio ma corrotta da un altro (es. il primo
    elemento di un payload a due tag) sfuggiva a ogni controllo. Qui si verifica
    che ogni chiamata JS e ogni contenuto di stringa dell'originale
    sopravvivano nella variante. Ritorna None se integro, altrimenti il motivo.
    """
    original_calls = _js_call_identifiers(original)
    transformed_calls = _js_call_identifiers(transformed)
    for name, count in original_calls.items():
        if transformed_calls.get(name, 0) < count:
            return (
                f"la chiamata JavaScript {name}(...) presente nell'originale non e' "
                f"piu' presente (o e' stata ridotta) nella variante: una "
                f"trasformazione l'ha corrotta (es. alert(1) trasformato in !(1), "
                f"dove '\\u0021' decodifica nel carattere '!'). Codifica "
                f"l'identificatore in modo fedele (deve ridecodificare esattamente "
                f"in {name!r}), non sostituirlo con altri caratteri."
            )
    missing = _js_string_char_alphabet(original) - _js_string_char_alphabet(transformed)
    if missing:
        lost = "".join(sorted(missing.elements()))
        return (
            "il contenuto di una stringa JavaScript dell'originale e' stato "
            f"corrotto nella variante: caratteri persi ({lost!r}). Esempio del "
            "difetto: 'KOBRA-XSS' diventato 'KOBR'+'XSS' (mancano 'A' e '-'). "
            "concatenation e template-literal devono conservare TUTTI i caratteri "
            "della stringa, limitandosi a spezzarla o a cambiarne i delimitatori."
        )
    return None


def _validate_payload_shape(
    payload: str,
    original: str,
    vuln_type: str,
    dbms: str = "unknown",
    context_hint: str = "",
) -> None:
    if not isinstance(payload, str) or not payload.strip():
        raise ValueError("Il payload restituito è vuoto o non testuale")
    if payload.strip() == original.strip():
        raise ValueError("Payload restituito senza trasformazioni")

    if vuln_type.lower() == "xss":
        decoded = _decode_common_encodings(payload)

        # 1) Il payload RAW deve contenere almeno un tag HTML reale.
        if not re.search(r"<\s*[a-z][a-z0-9:-]*\b", payload, re.IGNORECASE):
            raise ValueError(
                "Il payload non contiene alcun tag HTML reale (non codificato): "
                "il browser tratterebbe eventuali entita' (&lt;, &gt;) come testo "
                "e il payload non eseguirebbe nulla."
            )

        # 2) Rifiuta l'encoding dei delimitatori di markup.
        if re.search(
            r"&(?:lt|#0*60|#x0*3c);|&(?:gt|#0*62|#x0*3e);",
            payload,
            re.IGNORECASE,
        ):
            raise ValueError(
                "Il markup HTML strutturale non deve essere codificato con "
                "entita' (&lt;, &gt;): il browser lo tratterebbe come testo, "
                "non come markup. Applica l'encoding solo dentro il codice "
                "JavaScript o i valori testuali, mai ai delimitatori di tag."
            )

        # 2b) Rifiuta l'encoding di apici/backtick usati come delimitatori.
        # Se un apice (') o un backtick (`) che nell'originale era un
        # carattere letterale (delimitatore di stringa) sparisce perche'
        # codificato con un'entita', i passaggi successivi (concatenation,
        # template-literal), che cercano un apice/backtick letterale per
        # individuare la stringa da spezzare, non trovano piu' nulla e
        # falliscono in ogni ciclo di riparazione. Il conteggio dei
        # delimitatori letterali non deve mai diminuire rispetto
        # all'originale (puo' solo restare uguale o aumentare, come fa
        # legittimamente concatenation aggiungendo una coppia di apici).
        original_quote_like = len(re.findall(r"['\"`]", _decode_common_encodings(original)))
        transformed_quote_like = len(re.findall(r"['\"`]", payload))
        if original_quote_like > 0 and transformed_quote_like < original_quote_like:
            raise ValueError(
                "Uno o più apici/backtick letterali dell'originale sono stati codificati "
                "con un'entità invece di restare caratteri letterali: questo rompe la "
                "sintassi JavaScript e impedisce ai passaggi successivi (concatenation, "
                "template-literal) di individuare la stringa da trasformare. Applica "
                "l'encoding SOLO all'identificatore (es. 'alert') e, se presente, "
                "all'argomento numerico: non toccare mai gli apici (' \") o i backtick (`)."
            )

        # 3) Markup valido (sul decodificato).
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

        for quote in ("'", '"'):
            unescaped_count = len(re.findall(rf"(?<!\\){re.escape(quote)}", payload))
            if unescaped_count % 2:
                raise ValueError(f"Virgolette {quote} non bilanciate: possibile output troncato")

        # Integrita' sull'INTERO payload: nessuna chiamata JS e nessun contenuto
        # di stringa dell'originale deve essere perso o corrotto da un passaggio,
        # nemmeno in una regione che la tecnica corrente non tocca.
        integrity_error = _xss_integrity_failure(original, payload)
        if integrity_error:
            raise ValueError(integrity_error)

    elif vuln_type.lower() in {"sqli", "sql-injection", "sql_injection"}:
        decoded = _decode_common_encodings(payload)
        assessment = SQLiValidator().validate_payload(
            payload_id="obfuscated",
            value=decoded,
            dbms=dbms,
            context_hint=context_hint,
        )
        if not assessment.accepted:
            raise ValueError(
                "La variante SQLi non supera i controlli statici: "
                + " | ".join(assessment.issues)
            )


_EVENT_HANDLER_VALUE_RE = re.compile(
    r"\bon[a-z][a-z0-9_-]*\s*=\s*(?P<quote>[\"'])(?P<body>.*?)(?P=quote)",
    re.IGNORECASE | re.DOTALL,
)
# I payload generati usano spesso un valore NON quotato (onclick=alert(1)),
# che l'espressione sopra non intercetta: senza questo pattern, il fallback
# deterministico non ha modo di toccarli e l'intero lavoro ricade sull'LLM,
# che spesso si confonde e introduce apici tipografici o nomi di attributo
# corrotti (visto nei log: "on'mousemove", "on-moveMouse").
_UNQUOTED_EVENT_HANDLER_VALUE_RE = re.compile(
    r"\bon[a-z][a-z0-9_-]*\s*=(?!\s*[\"'])(?P<body>[^\s>]+)",
    re.IGNORECASE,
)
_SCRIPT_BODY_VALUE_RE = re.compile(
    r"<\s*script\b[^>]*>(?P<body>.*?)</\s*script\s*>",
    re.IGNORECASE | re.DOTALL,
)

# Caratteri non ammessi in un valore di attributo HTML non quotato (vedi lo
# scanner in _scan_html): se la riscrittura ne introduce uno, il valore va
# racchiuso tra apici dritti, mai apici tipografici o altri sostituti.
_UNQUOTED_UNSAFE_CHARS = set('<"\'`= \t\r\n')


def _needs_quoting(body: str) -> bool:
    return any(char in _UNQUOTED_UNSAFE_CHARS for char in body)


def _rewrite_first_js_region(
    value: str,
    rewrite: Callable[[str], Optional[str]],
) -> Optional[str]:
    """Applica una riscrittura locale al primo frammento JavaScript compatibile.

    Prova prima i valori di event handler quotati, poi quelli non quotati
    (aggiungendo apici dritti solo se la riscrittura lo richiede davvero),
    infine il corpo di uno <script>.
    """
    for match in _EVENT_HANDLER_VALUE_RE.finditer(value):
        body = match.group("body")
        rewritten = rewrite(body)
        if rewritten is not None and rewritten != body:
            start, end = match.span("body")
            return value[:start] + rewritten + value[end:]

    for match in _UNQUOTED_EVENT_HANDLER_VALUE_RE.finditer(value):
        body = match.group("body")
        rewritten = rewrite(body)
        if rewritten is not None and rewritten != body:
            start, end = match.span("body")
            if _needs_quoting(rewritten):
                replacement = '"' + rewritten.replace('"', "&quot;") + '"'
            else:
                replacement = rewritten
            return value[:start] + replacement + value[end:]

    for match in _SCRIPT_BODY_VALUE_RE.finditer(value):
        body = match.group("body")
        rewritten = rewrite(body)
        if rewritten is not None and rewritten != body:
            start, end = match.span("body")
            return value[:start] + rewritten + value[end:]
    return None


# Schemi di alternanza del case tra cui scegliere a caso a ogni chiamata, cosi'
# che payload diversi (o lo stesso payload in esecuzioni diverse) non ricevano
# sempre lo stesso identico pattern (es. sempre e solo indici pari alternati).
_CASE_MIXING_PATTERNS: tuple[Callable[[int], bool], ...] = (
    lambda index: index % 2 == 0,
    lambda index: index % 2 == 1,
    lambda index: True,
    lambda index: index % 3 != 1,
)


def _mixed_case_or_none(name: str) -> Optional[str]:
    """Prova gli schemi di alternanza in ordine casuale; restituisce il primo
    che produce davvero un cambiamento (serve per nomi molto corti, dove uno
    schema puo' non toccare l'unica lettera disponibile).
    """
    patterns = list(_CASE_MIXING_PATTERNS)
    random.shuffle(patterns)
    for pattern in patterns:
        changed = "".join(
            char.swapcase() if pattern(index) else char
            for index, char in enumerate(name)
        )
        if changed != name:
            return changed
    return None


def _fallback_case_mixing(value: str) -> Optional[str]:
    """Alterna il case delle lettere sia nel nome del TAG sia nel nome del
    PRIMO ATTRIBUTO HTML trovato, nella stessa trasformazione (prima si
    cambiava solo l'uno o l'altro, mai entrambi). Mai il case di JavaScript:
    e' case-sensitive. Lo schema di alternanza varia a ogni chiamata (vedi
    _CASE_MIXING_PATTERNS), cosi' payload diversi non ricevono sempre lo
    stesso identico pattern (es. sempre e solo <TaBlE>, mai <tAbLe> o <TABLE>).
    """
    current = value
    changed_any = False

    tag_pattern = re.compile(r"<\s*(?![!/])(?P<name>[A-Za-z][A-Za-z0-9:-]*)")
    match = tag_pattern.search(current)
    if match:
        name = match.group("name")
        changed = _mixed_case_or_none(name)
        if changed is not None:
            start, end = match.span("name")
            current = current[:start] + changed + current[end:]
            changed_any = True

    attr_pattern = re.compile(r"(?P<space>\s+)(?P<name>[A-Za-z_:][A-Za-z0-9:._-]*)(?=\s*=)")
    match = attr_pattern.search(current)
    if match:
        name = match.group("name")
        changed = _mixed_case_or_none(name)
        if changed is not None:
            start, end = match.span("name")
            current = current[:start] + changed + current[end:]
            changed_any = True

    if not changed_any:
        return None
    if _has_html_identifier_case_change(
        _decode_common_encodings(value),
        _decode_common_encodings(current),
    ):
        return current
    return None


# Schemi di encoding reversibile tra cui scegliere a caso: entity HTML
# decimale, entity HTML esadecimale, o escape unicode JavaScript (valido solo
# dentro un identificatore, es. alert, MAI al posto di un literal
# numerico: alert(1) non e' sintassi JS valida).
_ENCODING_SCHEMES = ("decimal_entity", "hex_entity", "js_unicode_escape")


def _encode_char(char: str, scheme: str) -> str:
    code = ord(char)
    if scheme == "decimal_entity":
        return f"&#{code};"
    if scheme == "hex_entity":
        return f"&#x{code:X};"
    if scheme == "js_unicode_escape":
        return f"\\u{code:04x}"
    raise ValueError(f"Schema di encoding sconosciuto: {scheme!r}")


def _fallback_encoding(value: str) -> Optional[str]:
    """Codifica un intero identificatore (es. 'alert' per intero, non un solo
    carattere) e, quando subito dopo c'e' un argomento numerico (es. il "1" in
    alert(1)), codifica anche quello: un singolo carattere codificato, o il
    solo nome della funzione con l'argomento lasciato in chiaro, sono
    trasformazioni troppo deboli per contare come encoding reale.

    Lo schema di encoding (entity decimale/esadecimale o escape unicode JS)
    viene scelto a caso a ogni chiamata, cosi' non tutti i payload finiscono
    codificati allo stesso modo identico. Un argomento numerico puo' pero'
    essere codificato solo con entity HTML, mai con escape unicode JS, perche'
    \\uXXXX e' valido solo dentro un identificatore e romperebbe un literal
    numerico.
    """
    scheme = random.choice(_ENCODING_SCHEMES)
    digit_scheme = "hex_entity" if scheme == "js_unicode_escape" else scheme

    def rewrite(body: str) -> Optional[str]:
        name_match = re.search(r"[A-Za-z]{2,}", body)
        if not name_match:
            return None
        name = name_match.group(0)
        encoded_name = "".join(_encode_char(char, scheme) for char in name)
        rewritten = body[: name_match.start()] + encoded_name + body[name_match.end():]

        # Se l'identificatore e' seguito (anche tra parentesi) da un argomento
        # numerico, codifica anche quello, cosi' l'encoding copre piu' del
        # solo nome della funzione.
        offset = name_match.start() + len(encoded_name)
        tail = rewritten[offset:]
        digit_match = re.match(r"\(?(?P<digits>[0-9]+)", tail)
        if digit_match:
            digits = digit_match.group("digits")
            encoded_digits = "".join(_encode_char(char, digit_scheme) for char in digits)
            d_start, d_end = digit_match.span("digits")
            rewritten = (
                rewritten[: offset + d_start] + encoded_digits + rewritten[offset + d_end :]
            )
        return rewritten

    return _rewrite_first_js_region(value, rewrite)


def _fallback_concatenation(value: str) -> Optional[str]:
    def rewrite(body: str) -> Optional[str]:
        literal = re.search(r"(?P<quote>['\"])(?P<text>[^'\"\\\r\n]{2,})(?P=quote)", body)
        if not literal:
            return None
        text_value = literal.group("text")
        midpoint = max(1, len(text_value) // 2)
        quote = literal.group("quote")
        replacement = (
            quote + text_value[:midpoint] + quote + "+"
            + quote + text_value[midpoint:] + quote
        )
        return body[:literal.start()] + replacement + body[literal.end():]

    return _rewrite_first_js_region(value, rewrite)


def _fallback_template_literal(value: str) -> Optional[str]:
    def rewrite(body: str) -> Optional[str]:
        literal = re.search(r"(?P<quote>['\"])(?P<text>[^'\"`\\\r\n]+)(?P=quote)", body)
        if not literal:
            return None
        replacement = "`" + literal.group("text") + "`"
        return body[:literal.start()] + replacement + body[literal.end():]

    return _rewrite_first_js_region(value, rewrite)


def _deterministic_xss_fallback(original: str, technique: str) -> Optional[str]:
    """Fallback locale per trasformazioni meccaniche e verificabili."""
    transformations = {
        "case-mixing": _fallback_case_mixing,
        "encoding": _fallback_encoding,
        "concatenation": _fallback_concatenation,
        "template-literal": _fallback_template_literal,
    }
    transform = transformations.get(technique)
    if transform is None:
        return None
    candidate = transform(original)
    if not candidate:
        return None
    try:
        _validate_payload_shape(candidate, original, "xss")
    except ValueError:
        return None
    if technique not in _detect_techniques(original, candidate, "xss"):
        return None
    return candidate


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
            "La trasformazione richiesta deve alternare il case DI PIU' lettere (non una sola) "
            "in un nome di tag o attributo HTML già presente — per esempio `onmousemove` -> "
            "`OnMoUsEmOvE`, non solo la prima lettera — oppure nelle parole chiave SQL come "
            "SELECT/UNION/WHERE (per SQLi). Un'unica lettera alternata è un'evasione troppo "
            "debole contro un filtro case-insensitive anche semplice.\n"
            "- VARIA lo schema di alternanza da un payload all'altro (non ripetere sempre lo "
            "stesso pattern): a volte alterna le lettere in posizione pari, a volte quelle in "
            "posizione dispari, a volte tutte, a volte solo alcune — l'importante è che il "
            "risultato sia diverso dall'originale e non sia sempre lo stesso identico schema.\n"
            "- Se nel payload è presente sia un tag sia un attributo HTML, alterna il case di "
            "ENTRAMBI nella stessa trasformazione, non solo di uno dei due.\n"
            "- Non modificare valori come href/src, numeri o identificatori JavaScript: "
            "JavaScript è case-sensitive.\n"
            "- Usa SOLO apici dritti (' oppure \"): non sostituire mai una lettera o un apice "
            "con un apice tipografico (' ' \" \") o un trattino speciale (— –); se lo fai, "
            "il nome dell'attributo o del tag risulta corrotto e il payload viene scartato."
        ),
        "encoding": (
            "Il validatore non ha rilevato una codifica valida, oppure la codifica ha rotto "
            "il markup, oppure è stato codificato un singolo carattere (non più sufficiente). "
            "REGOLE FERREE:\n"
            "- Devi codificare un IDENTIFICATORE INTERO di almeno 2 caratteri, non una sola "
            "lettera: ad esempio l'intera parola `alert` -> `&#x61;&#x6C;&#x65;&#x72;&#x74;`, "
            "mai solo la `a` iniziale (`&#97;lert` viene scartato: troppo debole).\n"
            "- Se dopo il nome della funzione c'è un argomento numerico (es. `alert(1)`), "
            "codifica anche quello con entità HTML (es. `alert(&#49;)`), cosi' l'encoding copre "
            "più del solo nome della funzione.\n"
            "- NON CODIFICARE MAI gli apici (' \") o i backtick (`): servono letterali ai "
            "passaggi successivi come concatenation e template-literal per trovare la "
            "stringa da trasformare, e se li codifichi quei passaggi falliscono sempre. "
            "Esempio: in `alert('KOBRA-XSS')` codifica SOLO `alert`, mai i due apici attorno "
            "a KOBRA-XSS.\n"
            "- VARIA lo schema di codifica tra un payload e l'altro: a volte entità decimale "
            "(`&#97;`), a volte esadecimale (`&#x61;`), a volte escape unicode JavaScript "
            "(`\\u0061`, valido SOLO dentro un identificatore, MAI al posto di un numero: "
            "`alert(\\u0031)` non è sintassi JavaScript valida, un argomento numerico va sempre "
            "codificato con entità HTML).\n"
            "- Applica l'encoding SOLO ai caratteri dentro il codice JavaScript o i valori "
            "testuali, MAI ai delimitatori di tag (`<` e `>`) e MAI al nome dell'attributo.\n"
            "- Se l'attributo non è tra virgolette (es. `onclick=alert(1)`), puoi racchiudere "
            "il valore tra apici dritti (\") se necessario, ma non alterare il nome "
            "dell'attributo e non usare apici tipografici o trattini speciali al suo posto.\n"
            "- Se scrivi `&lt;input&gt;` invece di `<input>`, il browser tratta il contenuto "
            "come TESTO e il payload non esegue nulla: il validatore lo boccia.\n"
            "- Esempio corretto: `<svg onload='alert(1)'>` -> "
            "`<svg onload='&#x61;&#x6C;&#x65;&#x72;&#x74;(&#x31;)'>`.\n"
            "- Esempio SBAGLIATO (troppo debole): `<svg onload='&#97;lert(1)'>` (un solo "
            "carattere codificato, argomento lasciato in chiaro).\n"
            "- Esempio SBAGLIATO (markup inerte): `&lt;svg onload=alert(1)&gt;`."
        ),
        "attribute-usage": (
            "Devi RIMPIAZZARE il tag <script> con un tag NON-script che usa un attributo "
            "event handler JavaScript. REGOLE FERREE:\n"
            "- Il tag <script> NON deve comparire nel payload trasformato.\n"
            "- Usa un tag come <svg>, <img>, <body>, <input>, <button>, <details> con "
            "onload, onerror, onclick, onmouseover, onfocus o ontoggle.\n"
            "- Quota sempre il valore dell'attributo HTML: usa doppi apici all'esterno "
            "e apici singoli dentro il codice JS, ad esempio `onload=\"alert('XSS')\"`.\n"
            "- Esempio di forma sintattica corretta: `<svg onload=\"alert('XSS')\">`; "
            "non usare `onload=alert('XSS')` senza virgolette esterne, perché il validatore "
            "rifiuta gli apici interni in un valore HTML non quotato.\n"
            "- NON codificare i delimitatori del markup: se scrivi &lt; o &gt; il browser "
            "tratta il contenuto come testo e la tecnica attribute-usage non e' applicata. "
            "Mantieni `<` e `>` reali e non usare virgolette tipografiche.\n"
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

    # ------------------------------------------------------------------
    # Confronto tra varianti: serve a evitare che due payload diversi
    # producano la stessa variante offuscata (o quasi). Usa token + len,
    # stessa forma del near-duplicate check del Generatore.
    # ------------------------------------------------------------------
    @staticmethod
    def _variant_similarity(a: str, b: str) -> float:
        na = re.sub(r"\s+", " ", a.strip().casefold())
        nb = re.sub(r"\s+", " ", b.strip().casefold())
        if not na or not nb:
            return 0.0
        ta = set(re.findall(r"[a-z0-9_]+|[^\sa-z0-9_]", na))
        tb = set(re.findall(r"[a-z0-9_]+|[^\sa-z0-9_]", nb))
        if not ta or not tb:
            return 0.0
        jacc = len(ta & tb) / len(ta | tb)
        len_ratio = min(len(na), len(nb)) / max(len(na), len(nb))
        return 0.5 * jacc + 0.5 * len_ratio

    def _find_near_duplicate_variant(
        self,
        current_text: str,
        existing_items: list[ObfuscatedPayload],
    ) -> Optional[str]:
        """Restituisce l'ID della variante gia' esportata troppo simile, o None."""
        for existing in existing_items:
            if self._variant_similarity(current_text, existing.obfuscated) >= self.config.variant_similarity_threshold:
                return existing.original_id
        return None

    def obfuscate(
        self,
        generation_result: GenerationResult,
        technique_hint: Optional[str] = None,
        prior_failures: Optional[list[str]] = None,
    ) -> ObfuscationResult:
        """Applica una tecnica; puo' ricevere gli errori dei cicli precedenti."""
        if len(generation_result.payloads) != 1:
            raise ValueError("obfuscate() richiede un solo payload; usare obfuscate_each() per un lotto")

        requested = self._parse_technique_hint(technique_hint)
        if len(requested) != 1:
            raise ValueError("obfuscate() richiede esattamente una tecnica per chiamata")

        payload = generation_result.payloads[0]
        technique = requested[0]
        vuln_type = generation_result.vuln_type

        self._last_raw_output = ""

        if vuln_type.strip().lower() in {"sqli", "sql-injection", "sql_injection"}:
            raise RuntimeError(
                "Offuscamento SQLi non applicato in questa build: le trasformazioni "
                "testuali (ad esempio case-mixing) possono essere usate per eludere filtri."
            )

        messages = [dict(message) for message in self.prompt_builder(generation_result.payloads, technique)]
        if prior_failures:
            previous_error_text = "\n".join(
                f"- {str(error)[-1200:]}" for error in prior_failures[-2:]
            )
            messages.append({
                "role": "user",
                "content": (
                    "CICLO DI RIPARAZIONE DELL'OFFUSCAMENTO: questa tecnica e' gia' stata "
                    "tentata nella sequenza precedente ma il controllo non l'ha riconosciuta.\n"
                    f"Errori dei tentativi precedenti:\n{previous_error_text}\n\n"
                    "Riparti dal valore corrente indicato nel messaggio iniziale, correggi "
                    "gli errori specifici e applica esclusivamente la tecnica assegnata. "
                    "Non ripetere un output gia' respinto."
                ),
            })
        last_error: Optional[Exception] = None
        attempt_errors: list[str] = []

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
                attempt_errors.append(f"tentativo {attempt}: {type(exc).__name__}: {exc}")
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
                attempt_errors.append(f"tentativo {attempt}: {type(exc).__name__}: {exc}")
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

        if vuln_type.strip().lower() == "xss":
            fallback = _deterministic_xss_fallback(payload.raw, technique)
            if fallback is not None:
                detected = _detect_techniques(payload.raw, fallback, vuln_type)
                logger.info(
                    "Fallback locale applicato: payload=%s tecnica=%s",
                    payload.id,
                    technique,
                )
                return ObfuscationResult(
                    vuln_type=vuln_type,
                    items=[ObfuscatedPayload(
                        original_id=payload.id,
                        obfuscated=fallback,
                        original_raw=payload.raw,
                        technique=technique,
                        technique_plausibile=True,
                        techniques_requested=[technique],
                        techniques_detected=detected,
                        techniques_failed=[],
                        transformation_source="fallback deterministico",
                        dbms=payload.dbms,
                    )],
                    model=self.config.model,
                    temperature=self.config.temperature,
                    raw_model_output=self._last_raw_output,
                )

        details = " | ".join(attempt_errors) or "nessun dettaglio disponibile"
        raise RuntimeError(
            f"Tecnica {technique!r} non applicata dopo {self.config.max_retries} tentativi "
            f"per payload={payload.id}. Dettagli: {details}"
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
            requested: list[str] = []
            for name in technique_plan.get(payload.id, []):
                canonical = normalise_technique_name(name)
                if canonical not in requested and canonical in TECHNIQUES:
                    requested.append(canonical)
            requested = [name for name in TECHNIQUES if name in requested]

            if not requested:
                skipped_payloads.append(payload.id)
                if vuln_type.strip().lower() in {"sqli", "sql-injection", "sql_injection"}:
                    failure_reasons[payload.id] = (
                        "offuscamento SQLi non eseguito: questa build non applica "
                        "trasformazioni testuali di elusione dei filtri"
                    )
                else:
                    failure_reasons[payload.id] = "nessuna tecnica candidata/applicabile assegnata"
                logger.warning("Payload %s saltato: %s", payload.id, failure_reasons[payload.id])
                continue

            sequence = [name for name in TECHNIQUE_APPLICATION_ORDER if name in requested]
            current_text = payload.raw
            step_errors: dict[str, list[str]] = {}
            transformation_sources: list[str] = []

            logger.info(
                "Piano offuscamento payload=%s tecniche=%s (sequenziale, max cicli riparazione=%d)",
                payload.id,
                sequence,
                self.config.max_sequence_repair_cycles,
            )

            def apply_step(technique: str, cycle_label: str) -> bool:
                """Esegue una tecnica sul risultato corrente senza perdere il testo valido."""
                nonlocal current_text
                current_candidate = PayloadCandidate(
                    id=payload.id,
                    raw=current_text,
                    technique_hint=payload.technique_hint,
                    dbms=payload.dbms,
                    context_hint=payload.context_hint,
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
                    step_result = self.obfuscate(
                        single_result,
                        technique_hint=technique,
                        prior_failures=step_errors.get(technique),
                    )
                    if not step_result.items:
                        raise RuntimeError("l'Offuscatore non ha restituito una variante")
                    updated_text = step_result.items[0].obfuscated
                    if not isinstance(updated_text, str) or not updated_text.strip():
                        raise RuntimeError("la variante restituita e' vuota o non testuale")
                    if updated_text.strip() == current_text.strip():
                        raise RuntimeError("il passaggio non ha modificato il valore corrente")

                    current_text = updated_text
                    source = step_result.items[0].transformation_source
                    if source and source not in transformation_sources:
                        transformation_sources.append(source)
                    if step_result.raw_model_output:
                        raw_outputs.append(step_result.raw_model_output)
                    logger.info(
                        "Passaggio completato: payload=%s tecnica=%s ciclo=%s",
                        payload.id,
                        technique,
                        cycle_label,
                    )
                    return True
                except RuntimeError as exc:
                    failure_detail = f"{cycle_label}: {exc}"
                    if self._last_raw_output:
                        failure_detail += (
                            "\nUltimo output respinto (non riproporlo): "
                            + self._last_raw_output[:700]
                        )
                        raw_outputs.append(self._last_raw_output)
                    step_errors.setdefault(technique, []).append(failure_detail)
                    logger.warning(
                        "Passaggio non applicato: payload=%s tecnica=%s ciclo=%s motivo=%s",
                        payload.id,
                        technique,
                        cycle_label,
                        exc,
                    )
                    return False

            # Primo ciclo: applica il piano nell'ordine stabilito.
            for technique in sequence:
                apply_step(technique, "iniziale")

            # Cicli di recupero: riprovano soltanto le tecniche che mancano
            # ancora nel risultato cumulativo, senza ricominciare da zero.
            for repair_cycle in range(1, self.config.max_sequence_repair_cycles + 1):
                detected_now = _detect_techniques(payload.raw, current_text, vuln_type)
                missing_now = [name for name in sequence if name not in detected_now]
                if not missing_now:
                    break

                logger.warning(
                    "Avvio ciclo di riparazione %d/%d per payload=%s; tecniche mancanti=%s",
                    repair_cycle,
                    self.config.max_sequence_repair_cycles,
                    payload.id,
                    missing_now,
                )
                for technique in sequence:
                    if technique in missing_now:
                        apply_step(technique, f"riparazione-{repair_cycle}")

            detected_final = _detect_techniques(payload.raw, current_text, vuln_type)
            failed_final = [name for name in requested if name not in detected_final]
            failed_details = [
                f"{technique}: " + " | ".join(step_errors.get(technique, []))
                for technique in failed_final
                if step_errors.get(technique)
            ]

            # Verifica finale cumulativa: i singoli passaggi validati non devono
            # produrre una composizione malformata quando vengono concatenati.
            try:
                _validate_payload_shape(
                    current_text,
                    payload.raw,
                    vuln_type,
                    dbms=payload.dbms,
                    context_hint=payload.context_hint,
                )
            except ValueError as exc:
                skipped_payloads.append(payload.id)
                failure_reasons[payload.id] = (
                    f"validazione finale della sequenza fallita dopo "
                    f"{self.config.max_sequence_repair_cycles} cicli di riparazione: {exc}"
                )
                logger.warning("Payload %s scartato dopo la validazione finale: %s", payload.id, exc)
                continue

            # ULTIMA RISORSA: se nessuna tecnica pianificata ha prodotto nulla,
            # prova una trasformazione deterministica diretta sul payload
            # originale con QUALUNQUE tecnica disponibile (non solo quelle
            # pianificate per questo payload), prima di arrenderti del tutto.
            # L'obiettivo e' che ogni payload generato finisca con ALMENO una
            # variante offuscata. Funziona solo se il markup e' comunque
            # valido: un payload strutturalmente rotto (es. attributi
            # separati da virgole, attributi con sintassi CSS malformata)
            # non puo' essere "aggiustato" qui, perche' ogni tecnica richiede
            # comunque un markup HTML valido a monte — in quel caso il
            # problema va risolto nel Generatore, non nell'Offuscatore.
            if current_text.strip() == payload.raw.strip() and vuln_type.strip().lower() == "xss":
                for last_resort_technique in TECHNIQUE_APPLICATION_ORDER:
                    candidate = _deterministic_xss_fallback(payload.raw, last_resort_technique)
                    if not candidate:
                        continue
                    try:
                        _validate_payload_shape(candidate, payload.raw, vuln_type)
                    except ValueError:
                        continue
                    current_text = candidate
                    detected_final = _detect_techniques(payload.raw, current_text, vuln_type)
                    failed_final = [name for name in requested if name not in detected_final]
                    transformation_sources.append("fallback deterministico (ultima risorsa)")
                    logger.info(
                        "Payload %s: nessuna tecnica pianificata riuscita, applicata come "
                        "ultima risorsa la tecnica %s",
                        payload.id,
                        last_resort_technique,
                    )
                    break

            # Se il testo non e' cambiato per niente nemmeno con l'ultima
            # risorsa, e' inutile esportarlo: il markup e' probabilmente
            # strutturalmente non valido (problema a monte, nel Generatore).
            if current_text.strip() == payload.raw.strip():
                skipped_payloads.append(payload.id)
                failure_reasons[payload.id] = (
                    "nessuna trasformazione riuscita (nemmeno con il tentativo di riserva); "
                    "probabile markup HTML non valido prodotto dal Generatore. "
                    "Tecniche non rilevate: "
                    + (", ".join(failed_final) if failed_final else ", ".join(requested))
                    + (". Dettagli: " + " || ".join(failed_details) if failed_details else "")
                )
                logger.warning("Payload %s non esportato: %s", payload.id, failure_reasons[payload.id])
                continue

            # POLITICA: se una tecnica richiesta non e' stata applicata,
            # scarta il payload intero invece di esportarlo come "parziale".
            if failed_final and self.config.skip_partial_variants:
                skipped_payloads.append(payload.id)
                failure_reasons[payload.id] = (
                    "nessuna variante valida: tecniche richieste non applicate "
                    + ", ".join(failed_final)
                    + (". Dettagli: " + " || ".join(failed_details) if failed_details else "")
                )
                logger.warning(
                    "Payload %s scartato (variante parziale): %s",
                    payload.id, failure_reasons[payload.id],
                )
                continue

            # POLITICA: se la variante e' troppo simile a una gia' esportata,
            # scarta per evitare duplicati mascherati.
            if self.config.skip_near_duplicate_variants:
                near_dup_of = self._find_near_duplicate_variant(current_text, all_items)
                if near_dup_of:
                    skipped_payloads.append(payload.id)
                    failure_reasons[payload.id] = (
                        f"variante troppo simile a {near_dup_of} "
                        f"(soglia {self.config.variant_similarity_threshold:.2f}); "
                        "scartata per non esportare duplicati."
                    )
                    logger.warning(
                        "Payload %s scartato (near-duplicate di %s)",
                        payload.id, near_dup_of,
                    )
                    continue

            all_items.append(
                ObfuscatedPayload(
                    original_id=payload.id,
                    obfuscated=current_text,
                    original_raw=payload.raw,
                    technique=" + ".join(detected_final),
                    technique_plausibile=not failed_final,
                    techniques_requested=requested,
                    techniques_detected=detected_final,
                    techniques_failed=failed_final,
                    transformation_source=" + ".join(transformation_sources) or "llm",
                    dbms=payload.dbms,
                )
            )
            if failed_final:
                failure_reasons[payload.id] = (
                    "passaggi ancora non riusciti dopo i cicli di riparazione: "
                    + ", ".join(failed_final)
                    + (". Dettagli: " + " || ".join(failed_details) if failed_details else "")
                )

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
                    original_raw=original_payload.raw,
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
        # Nome FISSO per tipo di vulnerabilita' (non un suffisso casuale):
        # ogni nuova esecuzione sovrascrive il file precedente dello stesso
        # tipo, invece di accumularne uno nuovo a ogni run.
        filename = f"{result.vuln_type}_obfuscated.json"
        path = Path(self.config.output_dir) / filename
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8") as file:
            json.dump(result.to_dict(), file, ensure_ascii=False, indent=2)
        logger.info("Risultato salvato (sovrascritto) in %s (%d varianti)", path, len(result.items))

    def export_to_txt(
        self,
        result: ObfuscationResult,
        path: Optional[str] = None,
        generation_result: Optional[GenerationResult] = None,
    ) -> Path:
        """Esporta un riepilogo con, per ogni voce, SIA l'originale SIA la
        variante offuscata: cosi' il file e' utilizzabile per i test anche
        quando una tecnica non e' stata applicata del tutto.

        Nome FISSO (non un suffisso casuale): ogni nuova esecuzione
        sovrascrive il file precedente dello stesso tipo di vulnerabilita'.
        `generation_result`, se passato, permette di scrivere anche il
        payload originale dei payload SALTATI (per cui nessuna variante e'
        stata ottenuta), cosi' restano comunque disponibili per i test.
        """
        if path is None:
            output_path = Path(self.config.output_dir) / f"{result.vuln_type}_obfuscated.txt"
        else:
            output_path = Path(path)
        output_path.parent.mkdir(parents=True, exist_ok=True)

        raw_by_id: dict[str, str] = {}
        if generation_result is not None:
            raw_by_id = {payload.id: payload.raw for payload in generation_result.payloads}

        with output_path.open("w", encoding="utf-8") as file:
            for item in result.items:
                status = "OK" if item.technique_plausibile is True else "PARZIALE"
                requested = ", ".join(item.techniques_requested) or "n/d"
                detected = ", ".join(item.techniques_detected) or "nessuna rilevata"
                failed = ", ".join(item.techniques_failed) or "nessuna"
                file.write(
                    f"# {item.original_id} | richieste: {requested} | rilevate: {detected} "
                    f"| non riconosciute: {failed} | {status}\n"
                )
                original_text = item.original_raw or raw_by_id.get(item.original_id, "")
                if original_text:
                    file.write(f"ORIGINALE: {original_text}\n")
                file.write(f"OFFUSCATO: {item.obfuscated}\n\n")
            for payload_id in result.skipped_payloads:
                file.write(
                    f"# {payload_id} | SALTATO: "
                    f"{result.failure_reasons.get(payload_id, 'motivo non disponibile')}\n"
                )
                original_text = raw_by_id.get(payload_id, "")
                if original_text:
                    file.write(
                        f"ORIGINALE (nessuna variante offuscata; usa questo per i test): "
                        f"{original_text}\n\n"
                    )
                else:
                    file.write("\n")
        logger.info(
            "Payload esportati (sovrascritti) in %s (%d varianti, %d saltati)",
            output_path, len(result.items), len(result.skipped_payloads),
        )
        return output_path