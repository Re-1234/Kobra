"""Pianifica in modo riproducibile tecniche compatibili con ciascun input.

Il planner sceglie combinazioni di ampiezza variabile, ma non assegna una
tecnica se il controllo preliminare non trova un contesto plausibile.
La pianificazione non certifica che l'LLM abbia applicato le trasformazioni.
"""

from __future__ import annotations

import random
import re
from collections import Counter
from typing import Any, Iterable, Mapping, Optional

TECHNIQUES: tuple[str, ...] = (
    "case-mixing",
    "attribute-usage",
    "encoding",
    "template-literal",
    "concatenation",
)

# Le trasformazioni strutturali vengono prima; encoding è ultimo perché può
# rendere meno leggibile la struttura su cui lavorano le altre trasformazioni.
TECHNIQUE_APPLICATION_ORDER: tuple[str, ...] = (
    "attribute-usage",
    "template-literal",
    "concatenation",
    "case-mixing",
    "encoding",
)

_ALIASES = {
    "case-mixing": "case-mixing",
    "case_mixing": "case-mixing",
    "attribute-usage": "attribute-usage",
    "attribute_usage": "attribute-usage",
    "attribute usage": "attribute-usage",
    "encoding": "encoding",
    "template-literal": "template-literal",
    "template_literal": "template-literal",
    "template literal": "template-literal",
    "concatenation": "concatenation",
    "concat": "concatenation",
}

_TAG_RE = re.compile(r"<\s*([a-z][a-z0-9:-]*)\b", re.IGNORECASE)
_EVENT_RE = re.compile(r"\bon[a-z][a-z0-9_-]*\s*=", re.IGNORECASE)
_SCRIPT_RE = re.compile(r"<\s*script\b[^>]*>(.*?)<\s*/\s*script\s*>", re.IGNORECASE | re.DOTALL)
_EVENT_VALUE_RE = re.compile(
    r"\bon[a-z][a-z0-9_-]*\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))",
    re.IGNORECASE,
)
_JS_STRING_RE = re.compile(r"(['\"])(?:\\.|(?!\1).)*?\1", re.DOTALL)
_ENCODING_SOURCE_RE = re.compile(r"[<>&\"']")


def normalise_technique_name(value: str) -> str:
    """Restituisce il nome canonico oppure solleva ValueError."""
    key = str(value).strip().lower()
    canonical = _ALIASES.get(key) or _ALIASES.get(key.replace("_", "-"))
    if canonical is None:
        raise ValueError(f"Tecnica non riconosciuta: {value!r}")
    return canonical


def _get_id(payload: Any) -> str:
    if isinstance(payload, str):
        value = payload
    else:
        value = getattr(payload, "id", None)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Payload senza id valido: {payload!r}")
    return value


def _get_raw(payload: Any) -> str:
    if isinstance(payload, str):
        return payload
    value = getattr(payload, "raw", None)
    return value if isinstance(value, str) else ""


def _javascript_contexts(raw: str) -> list[str]:
    contexts = [match.group(1) for match in _SCRIPT_RE.finditer(raw)]
    for match in _EVENT_VALUE_RE.finditer(raw):
        value = next((group for group in match.groups() if group is not None), "")
        contexts.append(value)
    return contexts


def applicable_techniques(payload: Any, vuln_type: str = "xss") -> list[str]:
    """Stima quali tecniche hanno un contesto plausibile nel payload.

    È un filtro preliminare euristico, non una prova formale di applicabilità.
    Le tecniche della lista sono in gran parte orientate a markup/JavaScript;
    per SQLi e command injection vengono ammesse soltanto le trasformazioni
    generiche che questo progetto sa classificare senza assumere una sintassi.
    """
    raw = _get_raw(payload)
    if not raw.strip():
        return []

    kind = (vuln_type or "xss").strip().lower()
    candidates: list[str] = []

    if kind == "xss":
        tags = [match.group(1).lower() for match in _TAG_RE.finditer(raw)]
        has_markup = bool(tags)
        has_event = bool(_EVENT_RE.search(raw))
        has_script = "script" in tags

        if has_markup:
            candidates.append("case-mixing")

        # Attribute usage è candidata solo quando il payload contiene un
        # elemento script convertibile e non usa già un event-handler.
        if has_script and not has_event:
            candidates.append("attribute-usage")

        # Encoding ha senso se sono presenti delimitatori o caratteri HTML.
        if _ENCODING_SOURCE_RE.search(raw):
            candidates.append("encoding")

        js_contexts = _javascript_contexts(raw)
        # Queste due tecniche riguardano stringhe/espressioni JavaScript: non
        # vengono assegnate se nel frammento JS non compare una stringa letterale.
        if any(_JS_STRING_RE.search(context) for context in js_contexts):
            candidates.append("template-literal")
            candidates.append("concatenation")

    elif kind in {"sqli", "sql-injection", "sql_injection"}:
        # Le tecniche HTML/JavaScript non vengono assegnate a input SQL.
        if re.search(r"\b(select|union|where|and|or|order|by)\b", raw, re.IGNORECASE):
            candidates.append("case-mixing")
        if _ENCODING_SOURCE_RE.search(raw) or any(char in raw for char in " ;=()%"):
            candidates.append("encoding")

    elif kind in {"cmd_injection", "command-injection", "command_injection"}:
        # Non si propone case-mixing sui comandi: molti nomi di comando Unix
        # sono case-sensitive. Si mantiene solo la trasformazione generica.
        if any(char in raw for char in " ;&|$()<>%"):
            candidates.append("encoding")

    return [name for name in TECHNIQUES if name in candidates]


def _normalise_candidates(
    ids: list[str],
    candidates_by_id: Optional[Mapping[str, Iterable[str]]],
    payloads_by_id: Mapping[str, Any],
    vuln_type: str,
) -> dict[str, list[str]]:
    if candidates_by_id is None:
        return {
            payload_id: applicable_techniques(payloads_by_id[payload_id], vuln_type)
            for payload_id in ids
        }

    unknown_ids = set(candidates_by_id) - set(ids)
    if unknown_ids:
        raise ValueError(f"ID presenti nei candidati ma non nei payload: {sorted(unknown_ids)}")

    result: dict[str, list[str]] = {}
    for payload_id in ids:
        names: list[str] = []
        for item in candidates_by_id.get(payload_id, ()):
            canonical = normalise_technique_name(str(item))
            if canonical not in names:
                names.append(canonical)
        result[payload_id] = [name for name in TECHNIQUES if name in names]
    return result


def build_technique_plan(
    payloads: Iterable[Any],
    candidates_by_id: Optional[Mapping[str, Iterable[str]]] = None,
    seed: Optional[int] = None,
    vuln_type: str = "xss",
) -> dict[str, list[str]]:
    """Restituisce ``{payload_id: [tecniche richieste]}`` rispettando i candidati.

    Con cinque payload e cinque tecniche candidabili per ciascun payload,
    pianifica cardinalità 1..5 in ordine mescolato. Se il contesto consente
    meno tecniche, le cardinalità vengono ridotte alla capacità realmente
    disponibile, senza forzare tecniche non applicabili.
    """
    items = list(payloads)
    ids = [_get_id(item) for item in items]
    if len(ids) != len(set(ids)):
        raise ValueError("Gli ID dei payload devono essere univoci")
    if not ids:
        return {}

    payloads_by_id = dict(zip(ids, items))
    candidates = _normalise_candidates(ids, candidates_by_id, payloads_by_id, vuln_type)
    rng = random.Random(seed)

    max_capacity = max((len(names) for names in candidates.values()), default=0)
    if max_capacity == 0:
        return {payload_id: [] for payload_id in ids}

    count = len(ids)
    base_sizes = list(range(1, max_capacity + 1))
    if count == 1:
        cardinalities = [max_capacity]
    else:
        cardinalities = [base_sizes[index % len(base_sizes)] for index in range(count)]
    rng.shuffle(cardinalities)
    targets = {
        payload_id: min(len(candidates[payload_id]), cardinalities[index])
        for index, payload_id in enumerate(ids)
    }

    # Ogni tecnica candidata nel lotto viene assegnata almeno una volta,
    # se esiste abbastanza capacità nei payload che la supportano.
    union_techniques = [name for name in TECHNIQUES if any(name in values for values in candidates.values())]
    total_slots = sum(targets.values())
    while total_slots < len(union_techniques):
        expandable = [
            payload_id for payload_id in ids
            if targets[payload_id] < len(candidates[payload_id])
        ]
        if not expandable:
            break
        rng.shuffle(expandable)
        expandable.sort(key=lambda pid: (targets[pid], -len(candidates[pid])))
        targets[expandable[0]] += 1
        total_slots += 1

    plan: dict[str, list[str]] = {payload_id: [] for payload_id in ids}
    availability = Counter(
        name for names in candidates.values() for name in set(names)
    )
    technique_order = list(union_techniques)
    rng.shuffle(technique_order)
    technique_order.sort(key=lambda name: availability[name])  # le più rare prima

    for technique in technique_order:
        eligible = [
            payload_id for payload_id in ids
            if technique in candidates[payload_id]
            and technique not in plan[payload_id]
            and len(plan[payload_id]) < targets[payload_id]
        ]
        if not eligible:
            continue
        rng.shuffle(eligible)
        eligible.sort(key=lambda pid: (len(plan[pid]), -targets[pid]))
        plan[eligible[0]].append(technique)

    # Riempie gli slot residui distribuendo prima le tecniche meno usate.
    usage = Counter(name for names in plan.values() for name in names)
    payload_order = list(ids)
    rng.shuffle(payload_order)
    for payload_id in payload_order:
        while len(plan[payload_id]) < targets[payload_id]:
            remaining = [
                name for name in candidates[payload_id]
                if name not in plan[payload_id]
            ]
            if not remaining:
                break
            rng.shuffle(remaining)
            remaining.sort(key=lambda name: usage[name])
            chosen = remaining[0]
            plan[payload_id].append(chosen)
            usage[chosen] += 1

    return {
        payload_id: [name for name in TECHNIQUES if name in selected]
        for payload_id, selected in plan.items()
    }


def technique_plan_summary(plan: Mapping[str, Iterable[str]]) -> dict[str, Any]:
    counts = Counter(name for names in plan.values() for name in names)
    return {
        "coverage": sorted(counts),
        "usage_count": dict(sorted(counts.items())),
        "combination_sizes": {payload_id: len(list(names)) for payload_id, names in plan.items()},
    }
