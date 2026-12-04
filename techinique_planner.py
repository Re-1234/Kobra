"""Pianificazione di tecniche compatibili con ciascun payload.

Il planner non assegna piu' tecniche soltanto in base al loro numero:
prima stima quali trasformazioni hanno senso per la struttura di ogni input,
poi seleziona combinazioni di ampiezza variabile tra quelle applicabili.
La compatibilita' e' euristica e va confermata dall'agente/validatore.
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

# Ordine consigliato per trasformazioni successive: prima la struttura HTML,
# poi le espressioni JavaScript, quindi modifiche testuali e codifica.
TECHNIQUE_APPLICATION_ORDER: tuple[str, ...] = (
    "attribute-usage",
    "concatenation",
    "template-literal",
    "case-mixing",
    "encoding",
)

_JS_CALL_RE = re.compile(r"\b[A-Za-z_$][\w$]*\s*\(")
_SCRIPT_TAG_RE = re.compile(r"<\s*script\b", re.IGNORECASE)
_EVENT_ATTRIBUTE_RE = re.compile(r"\bon[a-z][a-z0-9_-]*\s*=", re.IGNORECASE)


def _get_id(payload: Any) -> str:
    """Accetta PayloadCandidate oppure un semplice identificativo stringa."""
    if isinstance(payload, str):
        value = payload
    else:
        value = getattr(payload, "id", None)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Payload senza id valido: {payload!r}")
    return value


def _get_raw(payload: Any) -> str:
    if isinstance(payload, str):
        return ""
    value = getattr(payload, "raw", "")
    return value if isinstance(value, str) else ""


def applicable_techniques(payload: Any) -> list[str]:
    """Stima le tecniche candidate osservando il contenuto del payload.

    Regole volutamente conservative:
    - case-mixing: richiede testo alfabetico;
    - encoding: richiede caratteri riservati codificabili;
    - attribute-usage: candidato solo se c'e' un tag script da sostituire e
      il payload non usa gia' un event-handler HTML;
    - template-literal/concatenation: candidati se e' riconoscibile un contesto
      di chiamata JavaScript.

    Non prova che una trasformazione sia semanticamente corretta: e' solo un
    filtro preliminare per non chiedere al modello operazioni palesemente
    scollegate dalla struttura dell'input.
    """
    raw = _get_raw(payload)
    available: list[str] = []

    if any(char.isalpha() for char in raw):
        available.append("case-mixing")

    if re.search(r"[<>&\"'/%=]", raw):
        available.append("encoding")

    has_event_attribute = bool(_EVENT_ATTRIBUTE_RE.search(raw))
    if _SCRIPT_TAG_RE.search(raw) and not has_event_attribute:
        available.append("attribute-usage")

    if _JS_CALL_RE.search(raw):
        available.extend(("template-literal", "concatenation"))

    # Restituisce sempre l'ordine canonico e rimuove eventuali duplicati.
    return [name for name in TECHNIQUES if name in available]


def build_technique_plan(
    payloads: Iterable[Any],
    seed: int | None = None,
) -> dict[str, list[str]]:
    """Restituisce ``{payload_id: [tecniche...]}`` con cardinalita' variabile.

    Con cinque payload prova ad assegnare cardinalita' 1..5, ma ogni valore e'
    limitato al numero di tecniche candidate per quel payload. Se una tecnica
    non e' candidata per nessuno degli input, non viene inserita nel piano.
    Un seed intero rende l'esperimento riproducibile.
    """
    items = list(payloads)
    ids = [_get_id(item) for item in items]
    if len(ids) != len(set(ids)):
        raise ValueError("Gli ID dei payload devono essere univoci")
    if not ids:
        return {}

    rng = random.Random(seed)
    eligible_by_id = {payload_id: applicable_techniques(item) for payload_id, item in zip(ids, items)}
    count = len(ids)

    if count == 1:
        desired_cardinalities = [5]
    elif count <= 5:
        desired_cardinalities = [1 + round(index * 4 / (count - 1)) for index in range(count)]
    else:
        desired_cardinalities = [index % 5 + 1 for index in range(count)]

    rng.shuffle(desired_cardinalities)

    # Seleziona prima le tecniche meno utilizzate nel lotto, per distribuire
    # meglio la copertura senza imporre tecniche non compatibili.
    usage_count = {technique: 0 for technique in TECHNIQUES}
    plan: dict[str, list[str]] = {}
    for payload_id, desired in zip(ids, desired_cardinalities):
        candidates = eligible_by_id[payload_id][:]
        rng.shuffle(candidates)
        candidates.sort(key=lambda name: usage_count[name])
        selected = candidates[: min(desired, len(candidates))]
        # Randomizza l'ordine esposto, pur mantenendo l'ordine di applicazione
        # gestito separatamente dall'ObfuscatorAgent.
        rng.shuffle(selected)
        plan[payload_id] = selected
        for name in selected:
            usage_count[name] += 1

    # Copre le tecniche candidate rimaste fuori, se esiste un payload con
    # capacita' residua. Non forza mai una tecnica non applicabile.
    eligible_union = {name for values in eligible_by_id.values() for name in values}
    used_union = {name for values in plan.values() for name in values}
    for missing in sorted(eligible_union - used_union):
        candidates = [
            payload_id for payload_id in ids
            if missing in eligible_by_id[payload_id] and len(plan[payload_id]) < len(eligible_by_id[payload_id])
        ]
        if candidates:
            chosen_id = rng.choice(candidates)
            plan[chosen_id].append(missing)
            usage_count[missing] += 1

    return plan
