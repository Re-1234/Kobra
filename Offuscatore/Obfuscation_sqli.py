"""SQLi: trasformazioni deterministiche di riserva e builder dei candidati.

Estratte da xss_obfuscation_lib. Importano le primitive condivise da
obfuscation_core (validazione, rilevamento, keyword SQL, case-mixing).

Nota sul SQLiValidator: il suo masker converte i commenti /* */ in spazio
PRIMA di valutare la struttura, e riconosce le keyword SQL in modo
case-insensitive. Quindi case-mixing, commenti inline e whitespace alternativo
preservano la struttura e superano la validazione. encoding (percent-encoding)
e' valido sulla forma DECODIFICATA: _validate_payload_shape per SQLi decodifica
il payload prima di passarlo al SQLiValidator, coerente col fatto che il web
server decodifica l'input prima che raggiunga il DB.
"""

from __future__ import annotations

import re
from typing import Optional

from Offuscatore.Obfuscation_core import (
    _SQL_KEYWORDS_RE,
    _detect_techniques,
    _mixed_case_or_none,
    _validate_payload_shape,
)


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