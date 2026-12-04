"""Pianificazione riproducibile e bilanciata delle tecniche di offuscamento.

Il planner assegna a ogni payload un sottoinsieme di tecniche. Con cinque payload
assegna cardinalita' 1, 2, 3, 4 e 5 (in ordine mescolato), cosi' il lotto contiene
combinazioni di ampiezza diversa e copre tutte le tecniche disponibili.
"""

from __future__ import annotations

import random
from typing import Iterable, Any

TECHNIQUES: tuple[str, ...] = (
    "case-mixing",
    "attribute-usage",
    "encoding",
    "template-literal",
    "concatenation",
)


def _get_id(payload: Any) -> str:
    """Accetta PayloadCandidate oppure un semplice identificativo stringa."""
    if isinstance(payload, str):
        value = payload
    else:
        value = getattr(payload, "id", None)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Payload senza id valido: {payload!r}")
    return value


def build_technique_plan(
    payloads: Iterable[Any],
    seed: int | None = None,
) -> dict[str, list[str]]:
    """Restituisce ``{payload_id: [tecniche...]}``.

    - Per 5 payload, le cardinalita' assegnate sono esattamente 1..5.
    - Per meno di 5 payload, le cardinalita' sono distribuite tra 1 e 5.
    - Per piu' di 5 payload, il ciclo 1..5 viene ripetuto.
    - Il seed permette di ripetere lo stesso esperimento.

    La tecnica con cardinalita' 5 assicura che tutte le tecniche compaiano nel
    piano del lotto. Il planner pianifica le richieste: non certifica che il
    modello abbia poi applicato correttamente ogni trasformazione.
    """
    items = list(payloads)
    ids = [_get_id(item) for item in items]
    if len(ids) != len(set(ids)):
        raise ValueError("Gli ID dei payload devono essere univoci")
    if not ids:
        return {}

    rng = random.Random(seed)
    count = len(ids)

    if count == 1:
        cardinalities = [5]
    elif count <= 5:
        # Estremi inclusi, cardinalita' distinte quando possibile.
        cardinalities = [
            1 + round(index * 4 / (count - 1))
            for index in range(count)
        ]
    else:
        cardinalities = [index % 5 + 1 for index in range(count)]

    rng.shuffle(cardinalities)
    technique_order = list(TECHNIQUES)
    rng.shuffle(technique_order)
    start = rng.randrange(len(technique_order))

    plan: dict[str, list[str]] = {}
    for index, (payload_id, cardinality) in enumerate(zip(ids, cardinalities)):
        offset = (start + index * 2) % len(technique_order)
        selected = [
            technique_order[(offset + step) % len(technique_order)]
            for step in range(cardinality)
        ]
        plan[payload_id] = selected

    return plan
