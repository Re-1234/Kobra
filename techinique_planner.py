"""Pianificatore bilanciato delle tecniche candidate per payload.

Il planner NON inventa tecniche: riceve, per ogni payload, il sottoinsieme
reputato applicabile dal controllo di compatibilita' del progetto. Poi:
- assegna cardinalita' variabili in base alle tecniche disponibili;
- garantisce che ogni tecnica candidata nel lotto venga pianificata almeno una volta;
- distribuisce le tecniche rimanenti cercando di bilanciarne la frequenza;
- evita di privilegiare sistematicamente case-mixing.

Il piano descrive le trasformazioni richieste, non certifica che l'LLM le abbia
applicate. La verifica del risultato resta responsabilita' dell'ObfuscatorAgent.
"""

from __future__ import annotations

import random
from collections import Counter
from typing import Any, Iterable, Mapping, Optional

TECHNIQUES: tuple[str, ...] = (
    "case-mixing",
    "attribute-usage",
    "encoding",
    "template-literal",
    "concatenation",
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


def _get_id(payload: Any) -> str:
    if isinstance(payload, str):
        value = payload
    else:
        value = getattr(payload, "id", None)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Payload senza id valido: {payload!r}")
    return value


def _canonical(value: str) -> str:
    key = str(value).strip().lower().replace(" ", " ")
    canonical = _ALIASES.get(key)
    if canonical is None:
        canonical = _ALIASES.get(key.replace("_", "-"))
    if canonical is None:
        raise ValueError(f"Tecnica non riconosciuta: {value!r}")
    return canonical


def _normalise_candidates(
    ids: list[str],
    candidates_by_id: Optional[Mapping[str, Iterable[str]]],
) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {}
    if candidates_by_id is None:
        return {payload_id: list(TECHNIQUES) for payload_id in ids}

    unknown_ids = set(candidates_by_id) - set(ids)
    if unknown_ids:
        raise ValueError(f"ID presenti nei candidati ma non nei payload: {sorted(unknown_ids)}")

    for payload_id in ids:
        raw_candidates = candidates_by_id.get(payload_id, ())
        canonical: list[str] = []
        for item in raw_candidates:
            name = _canonical(str(item))
            if name not in canonical:
                canonical.append(name)
        # Mantiene l'ordine canonico e rende il piano riproducibile.
        result[payload_id] = [name for name in TECHNIQUES if name in canonical]
    return result


def _target_cardinalities(
    ids: list[str],
    candidates: Mapping[str, list[str]],
    rng: random.Random,
) -> dict[str, int]:
    """Distribuisce il numero di tecniche da 1 al massimo realmente disponibile.

    I payload con piu' tecniche candidate ricevono i target piu' alti. Questo
    evita di chiedere quattro trasformazioni a un input per cui sono candidate
    soltanto due. A parita' di candidati l'assegnazione viene mescolata.
    """
    shuffled = list(ids)
    rng.shuffle(shuffled)
    ordered = sorted(shuffled, key=lambda item: len(candidates[item]))
    count = len(ordered)
    targets: dict[str, int] = {}

    for rank, payload_id in enumerate(ordered):
        capacity = len(candidates[payload_id])
        if capacity == 0:
            targets[payload_id] = 0
        elif count == 1:
            targets[payload_id] = capacity
        else:
            # Cresce gradualmente da 1 fino alla capacita' del payload.
            target = 1 + round((capacity - 1) * rank / (count - 1))
            targets[payload_id] = min(capacity, max(1, target))
    return targets


def build_technique_plan(
    payloads: Iterable[Any],
    candidates_by_id: Optional[Mapping[str, Iterable[str]]] = None,
    seed: Optional[int] = None,
    max_technique_share: float = 0.60,
) -> dict[str, list[str]]:
    """Crea un piano bilanciato ``{payload_id: [tecniche richieste]}``.

    ``candidates_by_id`` deve contenere le tecniche candidate calcolate dal
    controllo di compatibilita' gia' presente nel progetto, ad esempio:

        {"p1": ["case-mixing", "encoding"],
         "p2": ["encoding", "template-literal", "concatenation"]}

    Una tecnica assente da tutti i candidati non viene forzata: va prima resa
    realmente applicabile dal generatore o dal controllo di compatibilita'.
    """
    items = list(payloads)
    ids = [_get_id(item) for item in items]
    if len(ids) != len(set(ids)):
        raise ValueError("Gli ID dei payload devono essere univoci")
    if not ids:
        return {}
    if not 0.0 < max_technique_share <= 1.0:
        raise ValueError("max_technique_share deve essere compreso tra 0 e 1")

    rng = random.Random(seed)
    candidates = _normalise_candidates(ids, candidates_by_id)
    plan: dict[str, list[str]] = {payload_id: [] for payload_id in ids}
    targets = _target_cardinalities(ids, candidates, rng)

    # Frequenza di disponibilita': le tecniche piu' rare vengono assegnate prima.
    availability = Counter(
        technique
        for names in candidates.values()
        for technique in set(names)
    )
    feasible = list(availability)
    rng.shuffle(feasible)
    feasible.sort(key=lambda name: availability[name])

    # Copertura del lotto: ogni tecnica presente in almeno un candidate set
    # viene assegnata almeno una volta, preferendo payload ancora sotto target.
    for technique in feasible:
        eligible = [
            payload_id
            for payload_id in ids
            if technique in candidates[payload_id] and technique not in plan[payload_id]
        ]
        if not eligible:
            continue
        rng.shuffle(eligible)
        eligible.sort(
            key=lambda payload_id: (
                len(plan[payload_id]) >= targets[payload_id],
                len(plan[payload_id]),
                len(candidates[payload_id]),
            )
        )
        plan[eligible[0]].append(technique)

    # Completa i piani fino alle cardinalita' assegnate scegliendo prima le
    # tecniche meno usate nel lotto: case-mixing non ha alcuna priorita' fissa.
    use_count = Counter(name for names in plan.values() for name in names)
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
            remaining.sort(key=lambda name: use_count[name])
            chosen = remaining[0]
            plan[payload_id].append(chosen)
            use_count[chosen] += 1

    # Anti-dominanza: se una tecnica e' selezionata su quasi tutti i payload,
    # prova a sostituirla con un'altra tecnica candidata per quello stesso ID.
    # Non rimuove mai l'unica occorrenza di una tecnica del lotto.
    usage_cap = max(1, int(len(ids) * max_technique_share + 0.999999))
    for overused in list(TECHNIQUES):
        while use_count[overused] > usage_cap:
            replaceable = [
                payload_id for payload_id in ids
                if overused in plan[payload_id]
                and len(plan[payload_id]) > 1
                and use_count[overused] > 1
            ]
            rng.shuffle(replaceable)
            replacement_found = False
            for payload_id in replaceable:
                alternatives = [
                    name for name in candidates[payload_id]
                    if name not in plan[payload_id] and name != overused
                    and use_count[name] < usage_cap
                ]
                if not alternatives:
                    continue
                rng.shuffle(alternatives)
                alternatives.sort(key=lambda name: use_count[name])
                replacement = alternatives[0]
                plan[payload_id].remove(overused)
                plan[payload_id].append(replacement)
                use_count[overused] -= 1
                use_count[replacement] += 1
                replacement_found = True
                break
            if not replacement_found:
                break

    # Ordine canonico leggibile nei log/report, senza alterare la combinazione.
    return {
        payload_id: [name for name in TECHNIQUES if name in selected]
        for payload_id, selected in plan.items()
    }


def technique_plan_summary(plan: Mapping[str, Iterable[str]]) -> dict[str, Any]:
    """Metriche descrittive per log e report."""
    counts = Counter(name for names in plan.values() for name in names)
    return {
        "coverage": sorted(counts),
        "usage_count": dict(sorted(counts.items())),
        "combination_sizes": {payload_id: len(list(names)) for payload_id, names in plan.items()},
    }
