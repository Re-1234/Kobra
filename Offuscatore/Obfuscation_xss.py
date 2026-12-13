"""XSS: trasformazioni deterministiche di riserva (fallback).

Estratte da xss_obfuscation_lib. Importano le primitive condivise da
obfuscation_core (validazione, rilevamento, case-mixing). Nessun import
circolare: il core non importa questo modulo.
"""

from __future__ import annotations

import random
import re
from typing import Callable, Optional

from Offuscatore.Obfuscation_core import (
    _decode_common_encodings,
    _detect_techniques,
    _has_html_identifier_case_change,
    _mixed_case_or_none,
    _validate_payload_shape,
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


def _concat_split_points(text: str) -> list:
    """Punti di taglio casuali: numero di pezzi 'n' generico e lunghezze variabili.

    Sceglie a caso in quanti segmenti spezzare la stringa (da 2 fino a tutti i
    caratteri separati) e dove tagliare. Ogni segmento resta di almeno 1
    carattere (tagli distinti in [1, len-1]), quindi la ricostruzione e' sempre
    esatta. Non e' riproducibile di proposito: ad ogni esecuzione la forma della
    concatenazione cambia, rendendo l'offuscamento piu' generico.
    """
    n = len(text)
    if n < 2:
        return []
    # Numero di tagli casuale: da 1 (2 pezzi) fino a n-1 (ogni carattere separato).
    num_cuts = random.randint(1, n - 1)
    # Posizioni di taglio distinte in [1, n-1] -> nessun pezzo vuoto.
    cuts = sorted(random.sample(range(1, n), num_cuts))
    return cuts


def _fallback_concatenation(value: str) -> Optional[str]:
    def rewrite(body: str) -> Optional[str]:
        literal = re.search(r"(?P<quote>['\"])(?P<text>[^'\"\\\r\n]{2,})(?P=quote)", body)
        if not literal:
            return None
        text_value = literal.group("text")
        quote = literal.group("quote")
        cuts = _concat_split_points(text_value)
        if not cuts:
            return None
        pieces = []
        start = 0
        for cut in cuts:
            pieces.append(text_value[start:cut])
            start = cut
        pieces.append(text_value[start:])
        # Nessun pezzo vuoto: se accade (testo troppo corto), ricade su 2 pezzi a meta'.
        if any(len(p) == 0 for p in pieces):
            mid = max(1, len(text_value) // 2)
            pieces = [text_value[:mid], text_value[mid:]]
        replacement = "+".join(quote + p + quote for p in pieces)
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