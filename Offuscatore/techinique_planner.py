"""Pianifica tecniche applicabili per XSS, SQLi e command injection.

La pianificazione è comune a tutte le vulnerabilità. Le tecniche candidabili
sono però specifiche del tipo di input e del contesto: in SQLi, per default,
si propone soltanto case-mixing. Encoding non è generico: richiede un decoder
applicativo verificato e non viene dedotto dalla semplice presenza di simboli.
"""

from __future__ import annotations

import random
import re
from typing import Any, Iterable

TECHNIQUES: tuple[str, ...] = (
    "case-mixing",
    "attribute-usage",
    "encoding",
    "template-literal",
    "concatenation",
)
TECHNIQUE_APPLICATION_ORDER: tuple[str, ...] = TECHNIQUES

_ALIASES = {
    "case mixing": "case-mixing",
    "case_mixing": "case-mixing",
    "case-mix": "case-mixing",
    "attribute usage": "attribute-usage",
    "attribute_usage": "attribute-usage",
    "template literal": "template-literal",
    "template_literal": "template-literal",
    "string-concatenation": "concatenation",
}

_XSS_EVENT_RE = re.compile(r"\bon[a-z]{3,}\s*=", re.IGNORECASE)
_XSS_JS_STRING_RE = re.compile(r"(?:'[^'\n]*'|\"[^\"\n]*\")")
_SQL_KEYWORD_RE = re.compile(
    r"\b(and|or|not|is|null|like|between|in|where|select|case|when|then|else|end)\b",
    re.IGNORECASE,
)
_CMD_SEPARATOR_RE = re.compile(r"(?:&&|\|\||[;&|`$])")


def normalise_technique_name(name: str) -> str:
    value = str(name).strip().lower()
    return _ALIASES.get(value, value.replace("_", "-"))


def _get(payload: Any, name: str, default: Any = None) -> Any:
    if isinstance(payload, dict):
        return payload.get(name, default)
    return getattr(payload, name, default)


def _mask_sql_literals_and_comments(value: str) -> str:
    """Maschera letterali/commenti per non scegliere case-mixing sul testo."""
    out: list[str] = []
    i = 0
    state = "code"
    quote = ""
    while i < len(value):
        ch = value[i]
        nxt = value[i + 1] if i + 1 < len(value) else ""
        if state == "code":
            if value.startswith("--", i):
                state = "line"
                out.append(" ")
                i += 2
            elif value.startswith("/*", i):
                state = "block"
                out.append(" ")
                i += 2
            elif ch == "#":
                state = "line"
                out.append(" ")
                i += 1
            elif ch in "'\"`":
                state = "quote"
                quote = ch
                out.append(" ")
                i += 1
            else:
                out.append(ch)
                i += 1
        elif state == "quote":
            if ch == "\\" and i + 1 < len(value):
                i += 2
            elif ch == quote:
                if nxt == quote:
                    i += 2
                else:
                    state = "code"
                    i += 1
            else:
                i += 1
        elif state == "line":
            if ch in "\r\n":
                state = "code"
                out.append(" ")
            i += 1
        elif state == "block":
            if value.startswith("*/", i):
                state = "code"
                i += 2
            else:
                i += 1
    return "".join(out)


def applicable_techniques(payload: Any, vuln_type: str = "xss") -> list[str]:
    raw = str(_get(payload, "raw", ""))
    kind = str(vuln_type).strip().lower()
    result: list[str] = []

    # Una query parametrizzata è un artefatto SQL da consegnare/integrare, non
    # un payload da offuscare. Manteniamo il passaggio nel planner comune, ma
    # non inventiamo trasformazioni cosmetiche prive di utilità difensiva.
    artifact_type = str(_get(payload, "artifact_type", "input_value"))
    if artifact_type == "sql_statement":
        return []
    if artifact_type == "sql_test_case":
        # I casi di test sono query SELECT parametrizzate; il solo case-mixing
        # delle keyword SQL è una trasformazione cosmetica e semantics-preserving.
        return ["case-mixing"] if _SQL_KEYWORD_RE.search(raw) else []

    if kind == "xss":
        if re.search(r"<[A-Za-z][^>]*>", raw):
            result.append("case-mixing")
        if _XSS_EVENT_RE.search(raw) or re.search(r"\b(src|href|style|data)\s*=", raw, re.I):
            result.append("attribute-usage")
        if re.search(r"&(?:#\d+|#x[0-9a-f]+|lt|gt|quot|amp);|%[0-9a-f]{2}", raw, re.I):
            result.append("encoding")
        if "${" in raw or _XSS_JS_STRING_RE.search(raw):
            result.extend(["template-literal", "concatenation"])

    elif kind in {"sqli", "sql-injection", "sql_injection"}:
        sql_code = _mask_sql_literals_and_comments(raw)
        # Senza un decoder verificato non candidiamo encoding per SQLi.
        if _SQL_KEYWORD_RE.search(sql_code):
            result.append("case-mixing")

    elif kind in {"cmd_injection", "command-injection", "command_injection"}:
        if _CMD_SEPARATOR_RE.search(raw):
            result.append("encoding")

    # Rimuove duplicati e mantiene l'ordine canonico.
    selected = set(result)
    return [name for name in TECHNIQUES if name in selected]


def build_technique_plan(
    payloads: Iterable[Any],
    candidates_by_id: dict[str, list[str]] | None = None,
    seed: int | None = None,
    vuln_type: str = "xss",
) -> dict[str, list[str]]:
    items = list(payloads)
    ids = [str(_get(item, "id", "")) for item in items]
    if any(not value for value in ids):
        raise ValueError("Ogni payload deve avere un ID non vuoto")
    if len(ids) != len(set(ids)):
        raise ValueError("Gli ID dei payload devono essere univoci")
    if not items:
        return {}

    rng = random.Random(seed)
    available_by_id: dict[str, list[str]] = {}
    for item in items:
        payload_id = str(_get(item, "id"))
        supplied = (candidates_by_id or {}).get(payload_id)
        available = supplied if supplied is not None else applicable_techniques(item, vuln_type)
        canonical = []
        for name in available:
            normalized = normalise_technique_name(name)
            if normalized in TECHNIQUES and normalized not in canonical:
                canonical.append(normalized)
        available_by_id[payload_id] = [name for name in TECHNIQUES if name in canonical]

    plan: dict[str, list[str]] = {payload_id: [] for payload_id in ids}
    ids_shuffled = list(ids)
    rng.shuffle(ids_shuffled)

    # Prima distribuisce almeno una tecnica applicabile a ogni payload.
    for payload_id in ids_shuffled:
        available = available_by_id[payload_id]
        if available:
            plan[payload_id] = [rng.choice(available)]

    # Poi copre, quando possibile, tutte le tecniche che almeno un payload supporta.
    all_candidates = [
        name for name in TECHNIQUES
        if any(name in available_by_id[payload_id] for payload_id in ids)
    ]
    for technique in all_candidates:
        if any(technique in selected for selected in plan.values()):
            continue
        eligible = [pid for pid in ids if technique in available_by_id[pid]]
        if eligible:
            chosen = min(eligible, key=lambda pid: len(plan[pid]))
            plan[chosen].append(technique)

    # Un piccolo numero di combinazioni aggiuntive, limitate alle candidate
    # reali del payload. Non si forza mai una tecnica non applicabile.
    for payload_id in ids:
        available = available_by_id[payload_id]
        if len(available) < 2:
            continue
        remaining = [name for name in available if name not in plan[payload_id]]
        rng.shuffle(remaining)
        if remaining and rng.random() < 0.35:
            plan[payload_id].append(remaining[0])

    return {
        payload_id: [name for name in TECHNIQUES if name in selected]
        for payload_id, selected in plan.items()
    }
