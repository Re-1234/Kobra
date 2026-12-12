"""Funzioni di supporto (pure) dell'Agente Offuscatore XSS.

Estratte da Obfuscator_agent.py per tenere quel file concentrato sulla classe
ObfuscatorAgent. Qui vivono: lo scanner HTML statico, codifica/decodifica,
rilevamento euristico delle tecniche, validazione di forma e integrita' del
payload, le trasformazioni deterministiche di riserva e il testo di feedback
correttivo. Nessuna di queste funzioni dipende dalla classe o dalla sua config.
"""

from __future__ import annotations

import base64
import binascii
import html
import json
import random
import re
from collections import Counter
from dataclasses import dataclass
from typing import Callable, Optional
from urllib.parse import unquote

from Offuscatore.techinique_planner import TECHNIQUES
from Generatore.sql_validator import SQLiValidator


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
    elif vuln_type.lower() in {"cmd_injection", "command-injection", "command_injection"}:
        # Command injection: tecniche shell lessicali + incapsulamento base64.
        # Il rilevamento e' delegato a _cmd_techniques_detected (confronto dei
        # marker introdotti), coerente con _cmd_decode usato dalla validazione.
        detected.discard("encoding")  # per cmd conta solo "cmd-encoding"
        detected |= _cmd_techniques_detected(original, transformed)
    else:
        # SQLi (e altre vulnerabilità non-HTML): case-mixing sulle keyword SQL,
        # commenti inline /**/ e whitespace alternativo. encoding e' gia' gestito
        # sopra (blocco condiviso) sulla forma decodificata.
        if _sql_keyword_case_changed(old_decoded, new_decoded):
            detected.add("case-mixing")
        if transformed.count("/*") > original.count("/*"):
            detected.add("inline-comment")
        if _whitespace_kind_added(original, transformed):
            detected.add("whitespace")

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
            # Qui si valida una variante OFFUSCATA: il commento inline /**/ e' una
            # tecnica di elusione legittima e non va rifiutato (in generazione
            # invece resta vietato, perche' il flag di default e' False).
            allow_obfuscation_comments=True,
        )
        if not assessment.accepted:
            raise ValueError(
                "La variante SQLi non supera i controlli statici: "
                + " | ".join(assessment.issues)
            )

    elif vuln_type.lower() in {"cmd_injection", "command-injection", "command_injection"}:
        # La variante e' valida se, de-offuscata, riproduce lo stesso comando
        # dell'originale (semantica shell preservata) e resta un'iniezione con
        # un'ancora di concatenazione.
        decoded_variant = _cmd_decode(payload)
        decoded_original = _cmd_decode(original)
        if _cmd_norm(decoded_variant) != _cmd_norm(decoded_original):
            raise ValueError(
                "La trasformazione cambia il comando eseguito: de-offuscata "
                f"{decoded_variant!r} non coincide con l'originale {decoded_original!r}. "
                "Le tecniche shell (${IFS}, apici vuoti, backslash, base64) devono "
                "essere annullate dalla shell senza alterare il comando."
            )
        if not _CMD_ANCHOR_RE.search(decoded_variant):
            raise ValueError(
                "La variante de-offuscata non contiene piu' un'ancora di "
                "concatenazione shell (; | && || ` $()): non si innesterebbe."
            )
        for quote in ("'", '"'):
            if len(re.findall(re.escape(quote), payload)) % 2:
                raise ValueError(f"Apici {quote} non bilanciati nella variante cmd injection.")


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


# ---------------------------------------------------------------------------
# SQLi: rilevamento e trasformazioni deterministiche.
#
# Nota sul SQLiValidator: il suo masker converte i commenti /* */ in spazio
# PRIMA di valutare la struttura, e riconosce le keyword SQL in modo
# case-insensitive. Quindi case-mixing, commenti inline e whitespace
# alternativo preservano la struttura e superano la validazione. encoding
# (percent-encoding) e' invece valido sulla forma DECODIFICATA: _validate_payload_shape
# per SQLi decodifica il payload prima di passarlo al SQLiValidator, coerente
# col fatto che il web server decodifica l'input prima che raggiunga il DB.
# ---------------------------------------------------------------------------

_SQL_KEYWORDS_RE = re.compile(
    r"\b(and|or|union|select|where|null|not|is|like|between|in|exists|case|"
    r"when|then|having|order|by|group|from|as|limit|offset|true|false|"
    r"distinct|join|on|asc|desc)\b",
    re.IGNORECASE,
)


def _sql_keyword_case_changed(original: str, transformed: str) -> bool:
    """True se almeno una keyword SQL ha cambiato spelling (solo maiuscole/minuscole)."""
    old_kw = _SQL_KEYWORDS_RE.findall(original)
    new_kw = _SQL_KEYWORDS_RE.findall(transformed)
    for old, new in zip(old_kw, new_kw):
        if old != new and old.casefold() == new.casefold():
            return True
    return False


def _whitespace_kind_added(original: str, transformed: str) -> bool:
    """True se la variante introduce tab/newline assenti nell'originale
    (sostituzione di uno spazio con un separatore whitespace alternativo)."""
    if "\t" in transformed and "\t" not in original:
        return True
    if "\n" in transformed and "\n" not in original:
        return True
    return False


def _fallback_sql_case_mixing(value: str) -> Optional[str]:
    """Alterna il case di tutte le keyword SQL trovate (SELECT -> SeLeCt)."""
    changed = False

    def _repl(match: "re.Match[str]") -> str:
        nonlocal changed
        mixed = _mixed_case_or_none(match.group(0))
        if mixed and mixed != match.group(0):
            changed = True
            return mixed
        return match.group(0)

    out = _SQL_KEYWORDS_RE.sub(_repl, value)
    return out if changed else None


def _fallback_sql_encoding(value: str) -> Optional[str]:
    """Percent-encoding conservativo: codifica gli spazi (%20) oppure, in loro
    assenza, le lettere della prima keyword SQL. Non tocca mai gli apici, che in
    SQLi sono delimitatori di breakout semanticamente critici."""
    if " " in value:
        return value.replace(" ", "%20")
    match = _SQL_KEYWORDS_RE.search(value)
    if not match:
        return None
    keyword = match.group(0)
    encoded = "".join(f"%{ord(char):02X}" for char in keyword)
    return value[:match.start()] + encoded + value[match.end():]


# Le tecniche SQLi devono comporsi in QUALUNQUE ordine. Il caso critico e'
# quando encoding gira prima di inline-comment/whitespace: gli spazi diventano
# %20, quindi spariscono sia i confini di parola delle keyword sia gli spazi
# letterali su cui le versioni "ingenue" si agganciavano. Per questo ogni
# tecnica propone PIU' punti di aggancio (candidati) in ordine di preferenza, e
# _deterministic_sqli_fallback tiene il primo che valida ed e' rilevato.

def _sql_case_mixing_candidates(value: str) -> list[str]:
    out = _fallback_sql_case_mixing(value)
    return [out] if out else []


def _sql_encoding_candidates(value: str) -> list[str]:
    out = _fallback_sql_encoding(value)
    return [out] if out else []


def _sql_inline_comment_candidates(value: str) -> list[str]:
    """Posizioni possibili per un commento vuoto /**/, in ordine di preferenza.
    Il masker del SQLiValidator converte /**/ in uno spazio, quindi la struttura
    resta valida. Robusto rispetto all'ordine: i candidati 2) e 4) coprono il
    caso in cui encoding ha gia' sostituito gli spazi con %20."""
    candidates: list[str] = []
    # 1) subito dopo la prima keyword SQL con confine di parola
    match = _SQL_KEYWORDS_RE.search(value)
    if match:
        candidates.append(value[:match.end()] + "/**/" + value[match.end():])
    # 2) accanto a un separatore gia' percent-encodato (%20)
    enc = value.find("%20")
    if enc >= 0:
        pos = enc + 3
        candidates.append(value[:pos] + "/**/" + value[pos:])
    # 3) sostituisci il primo spazio letterale con /**/
    sp = value.find(" ")
    if sp >= 0:
        candidates.append(value[:sp] + "/**/" + value[sp + 1:])
    # 4) dopo la prima sequenza di lettere (keyword anche senza confine netto)
    letters = re.search(r"[A-Za-z]{2,}", value)
    if letters:
        candidates.append(value[:letters.end()] + "/**/" + value[letters.end():])
    return candidates


def _sql_whitespace_candidates(value: str) -> list[str]:
    """Modi per introdurre un whitespace alternativo (tab), robusti all'ordine."""
    candidates: list[str] = []
    # 1) sostituisci il primo spazio letterale con un tab
    sp = value.find(" ")
    if sp >= 0:
        candidates.append(value[:sp] + "\t" + value[sp + 1:])
    # 2) nessuno spazio letterale (encoding ha gia' fatto %20): tab accanto a %20
    enc = value.find("%20")
    if enc >= 0:
        pos = enc + 3
        candidates.append(value[:pos] + "\t" + value[pos:])
    # 3) un tab subito dopo la prima keyword
    match = _SQL_KEYWORDS_RE.search(value)
    if match:
        candidates.append(value[:match.end()] + "\t" + value[match.end():])
    return candidates


_SQLI_CANDIDATE_BUILDERS = {
    "case-mixing": _sql_case_mixing_candidates,
    "inline-comment": _sql_inline_comment_candidates,
    "whitespace": _sql_whitespace_candidates,
    "encoding": _sql_encoding_candidates,
}


def _deterministic_sqli_fallback(
    original: str,
    technique: str,
    dbms: str = "unknown",
    context_hint: str = "",
) -> Optional[str]:
    """Trasformazione SQLi deterministica e verificata, indipendente dall'ordine.

    Prova in sequenza i candidati della tecnica; per ciascuno valida la variante
    con _validate_payload_shape (che per SQLi decodifica e passa al SQLiValidator)
    e conferma che la tecnica sia effettivamente rilevata. Restituisce il primo
    candidato valido, altrimenti None (cosi' il chiamante salta la tecnica invece
    di esportare una variante rotta).
    """
    builder = _SQLI_CANDIDATE_BUILDERS.get(technique)
    if builder is None:
        return None
    for candidate in builder(original):
        if not candidate or candidate.strip() == original.strip():
            continue
        try:
            _validate_payload_shape(candidate, original, "sqli", dbms=dbms, context_hint=context_hint)
        except ValueError:
            continue
        if technique in _detect_techniques(original, candidate, "sqli"):
            return candidate
    return None


# ---------------------------------------------------------------------------
# Command injection: rilevamento e trasformazioni deterministiche.
#
# Come per SQLi, affidare l'offuscamento a un LLM romperebbe la sintassi shell.
# Qui le tecniche sono trasformazioni lessicali ben definite che la shell annulla
# PRIMA di eseguire il comando:
#   - ifs-substitution : uno spazio -> ${IFS}
#   - quote-insertion  : apici vuoti dentro una parola (c''at), concatenati dalla shell
#   - backslash-insertion : backslash prima di un carattere ordinario (ca\t)
#   - cmd-encoding     : il comando incapsulato in base64 e decodificato a runtime
#                        (echo <b64>|base64 -d|sh)
# _cmd_decode() inverte TUTTE queste trasformazioni (in qualunque ordine e
# combinazione), cosi' la validazione e il rilevamento avvengono sulla forma
# de-offuscata: e' l'equivalente del "decodificato" usato per SQLi.
# Il case-mixing NON e' incluso: i comandi Linux sono case-sensitive.
# ---------------------------------------------------------------------------

_CMD_IFS_RE = re.compile(r"\$\{IFS\}|\$IFS")
_CMD_EMPTY_QUOTES_RE = re.compile(r"''|\"\"")
_CMD_BACKSLASH_RE = re.compile(r"\\(\w)")
_CMD_ENCODING_RE = re.compile(
    r"echo\s+([A-Za-z0-9+/=]+)\s*\|\s*base64\s+-d\s*\|\s*sh"
)
_CMD_SEP_PREFIX_RE = re.compile(r"^(\s*(?:;|\|\||&&|\|)\s+)(.+)$", re.DOTALL)
_CMD_ANCHOR_RE = re.compile(r"(?:&&|\|\||;|\||`|\$\()")


def _cmd_norm(value: str) -> str:
    """Normalizza gli spazi per confrontare due forme shell equivalenti."""
    return re.sub(r"\s+", " ", str(value or "")).strip()


def _cmd_strip_lexical(value: str) -> str:
    """Annulla solo le tecniche lessicali: ${IFS}->spazio, apici vuoti, backslash."""
    text = _CMD_IFS_RE.sub(" ", str(value or ""))
    text = _CMD_EMPTY_QUOTES_RE.sub("", text)
    text = _CMD_BACKSLASH_RE.sub(r"\1", text)
    return text


def _cmd_decode(value: str) -> str:
    """De-offusca un frammento shell invertendo tutte le tecniche note.

    Applica in sequenza: ${IFS}->spazio, rimozione apici vuoti, rimozione
    backslash, decodifica base64 del blocco cmd-encoding. Ripete finche' la
    stringa e' stabile, cosi' una combinazione di tecniche (es. apici dentro il
    blob base64) viene annullata completamente.
    """
    text = str(value or "")
    for _ in range(4):
        before = text
        text = _cmd_strip_lexical(text)

        def _dec(match: "re.Match[str]") -> str:
            token = match.group(1)
            try:
                return base64.b64decode(token, validate=True).decode("utf-8", "replace")
            except (binascii.Error, ValueError):
                return match.group(0)

        text = _CMD_ENCODING_RE.sub(_dec, text)
        if text == before:
            break
    return text


def _cmd_brace_spans(value: str) -> list[tuple[int, int]]:
    """Posizioni delle espansioni ${...}: le tecniche lessicali non devono entrarci."""
    return [(m.start(), m.end()) for m in re.finditer(r"\$\{[^}]*\}", value)]


def _cmd_first_word_outside_braces(value: str) -> Optional["re.Match[str]"]:
    """Prima sequenza di >=2 lettere che non cade dentro una ${...}."""
    spans = _cmd_brace_spans(value)
    for match in re.finditer(r"[A-Za-z]{2,}", value):
        if not any(start <= match.start() < end for start, end in spans):
            return match
    return None


# --- builder delle singole tecniche (order-independent) --------------------

def _cmd_ifs_candidates(value: str) -> list[str]:
    """Sostituisce il primo spazio letterale con ${IFS}."""
    idx = value.find(" ")
    if idx < 0:
        return []
    return [value[:idx] + "${IFS}" + value[idx + 1:]]


def _cmd_quote_candidates(value: str) -> list[str]:
    """Inserisce una coppia di apici vuoti dentro la prima parola di >=2 lettere.

    La shell concatena le stringhe adiacenti (c''at -> cat), quindi il comando
    resta identico; funziona anche dentro il token base64 (echo a''WQ= -> aWQ=).
    Evita le espansioni ${...}: '' dentro ${IFS} la renderebbe malformata.
    """
    match = _cmd_first_word_outside_braces(value)
    if not match:
        return []
    pos = match.start() + 1
    return [value[:pos] + "''" + value[pos:]]


def _cmd_backslash_candidates(value: str) -> list[str]:
    """Inserisce un backslash prima di una lettera (anche singola) del comando.

    La shell tratta \\x (x ordinario) come x, quindi ca\\t -> cat e \\id -> id;
    funziona quindi anche dopo che quote-insertion ha gia' spezzato una parola
    corta (i''d -> i''\\d). Evita le espansioni ${...} e le lettere gia'
    precedute da un backslash.
    """
    spans = _cmd_brace_spans(value)
    for match in re.finditer(r"[A-Za-z]", value):
        pos = match.start()
        if any(start <= pos < end for start, end in spans):
            continue
        if pos > 0 and value[pos - 1] == "\\":
            continue
        return [value[:pos] + "\\" + value[pos:]]
    return []


def _cmd_encoding_candidates(value: str) -> list[str]:
    """Incapsula il comando (dopo il separatore) in base64 decodificato a runtime."""
    if "base64 -d" in value:
        return []
    match = _CMD_SEP_PREFIX_RE.match(value)
    if not match:
        return []
    prefix, body = match.group(1), match.group(2).strip()
    if not body:
        return []
    token = base64.b64encode(body.encode("utf-8")).decode("ascii")
    return [f"{prefix}echo {token}|base64 -d|sh"]


_CMD_CANDIDATE_BUILDERS = {
    "ifs-substitution": _cmd_ifs_candidates,
    "quote-insertion": _cmd_quote_candidates,
    "backslash-insertion": _cmd_backslash_candidates,
    "cmd-encoding": _cmd_encoding_candidates,
}


def _cmd_techniques_detected(original: str, transformed: str) -> set[str]:
    """Rileva le tecniche shell confrontando original e transformed."""
    detected: set[str] = set()
    if len(_CMD_IFS_RE.findall(transformed)) > len(_CMD_IFS_RE.findall(original)):
        detected.add("ifs-substitution")
    if len(_CMD_EMPTY_QUOTES_RE.findall(transformed)) > len(_CMD_EMPTY_QUOTES_RE.findall(original)):
        detected.add("quote-insertion")
    if len(_CMD_BACKSLASH_RE.findall(transformed)) > len(_CMD_BACKSLASH_RE.findall(original)):
        detected.add("backslash-insertion")
    # Encoding: cerca il blocco echo <b64>|base64 -d|sh sulla forma ripulita
    # dalle lessicali, cosi' una quote/backslash su echo/base64 (es. e\cho) non
    # nasconde l'incapsulamento. Conta solo se il comando resta preservato.
    enc_before = bool(_CMD_ENCODING_RE.search(_cmd_strip_lexical(original)))
    enc_after = bool(_CMD_ENCODING_RE.search(_cmd_strip_lexical(transformed)))
    if enc_after and not enc_before:
        if _cmd_norm(_cmd_decode(transformed)) == _cmd_norm(_cmd_decode(original)):
            detected.add("cmd-encoding")
    return detected


def _deterministic_cmd_fallback(original: str, technique: str) -> Optional[str]:
    """Trasformazione cmd deterministica e verificata, indipendente dall'ordine.

    Prova i candidati della tecnica; per ciascuno valida la forma (che per cmd
    de-offusca e confronta col comando originale) e conferma il rilevamento.
    """
    builder = _CMD_CANDIDATE_BUILDERS.get(technique)
    if builder is None:
        return None
    for candidate in builder(original):
        if not candidate or candidate.strip() == original.strip():
            continue
        try:
            _validate_payload_shape(candidate, original, "cmd_injection")
        except ValueError:
            continue
        if technique in _cmd_techniques_detected(original, candidate):
            return candidate
    return None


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