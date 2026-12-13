"""Command injection: builder dei candidati e fallback deterministico.

Estratte da xss_obfuscation_lib. Importano le primitive condivise da
obfuscation_core (decodifica/rilevamento shell e validazione di forma). I
builder producono le trasformazioni lessicali (${IFS}, apici vuoti, backslash) e
l'incapsulamento base64; _cmd_decode in core le inverte tutte, quindi la
validazione avviene sulla forma de-offuscata.
"""

from __future__ import annotations

import base64
import re
from typing import Optional

from Offuscatore.Obfuscation_core import (
    _cmd_techniques_detected,
    _validate_payload_shape,
)

_CMD_SEP_PREFIX_RE = re.compile(r"^(\s*(?:;|\|\||&&|\|)\s+)(.+)$", re.DOTALL)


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