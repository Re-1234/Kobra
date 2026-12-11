"""Pianifica tecniche applicabili per XSS, SQLi e command injection.

La pianificazione è comune, ma le tecniche candidabili dipendono dal tipo di
input e dalla struttura del payload. In questa build l'offuscamento SQLi è
disattivato. Per XSS, encoding viene proposto solo in un event-handler HTML,
dove le character reference vengono risolte dal parser prima del codice JS.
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
TECHNIQUE_APPLICATION_ORDER: tuple[str, ...] = (
    "case-mixing",
    "attribute-usage",
    # concatenation/template-literal PRIMA di encoding: entrambe cercano un
    # apice o un backtick letterale per individuare la stringa da spezzare.
    # Se encoding gira per primo e (per errore del modello) codifica proprio
    # quell'apice, concatenation/template-literal non trovano più nulla da
    # trasformare e falliscono sistematicamente nei cicli di riparazione.
    "concatenation",
    "template-literal",
    "encoding",
)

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

_XSS_EVENT_HANDLER_RE = re.compile(
    r"\bon[a-z][a-z0-9_-]*\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))",
    re.IGNORECASE,
)
_XSS_SCRIPT_BODY_RE = re.compile(
    r"<\s*script\b[^>]*>(.*?)</\s*script\s*>",
    re.IGNORECASE | re.DOTALL,
)
_XSS_JS_STRING_RE = re.compile(r"(?:'[^'\n]*'|\"[^\"\n]*\")")
_CMD_SEPARATOR_RE = re.compile(r"(?:&&|\|\||[;&|`$])")


def normalise_technique_name(name: str) -> str:
    value = str(name).strip().lower()
    return _ALIASES.get(value, value.replace("_", "-"))


def _get(payload: Any, name: str, default: Any = None) -> Any:
    if isinstance(payload, dict):
        return payload.get(name, default)
    return getattr(payload, name, default)


def applicable_techniques(payload: Any, vuln_type: str = "xss") -> list[str]:
    """Restituisce le tecniche compatibili con la struttura del candidato.

    Per XSS, encoding è candidabile quando il valore è dentro un attributo
    event-handler: in quel punto il parser HTML risolve le character reference
    prima che il codice JavaScript dell'handler venga interpretato. Non viene
    invece proposto per il corpo di <script>, dove le entità HTML non vengono
    decodificate come codice JavaScript.
    """
    raw = str(_get(payload, "raw", ""))
    kind = str(vuln_type).strip().lower()
    result: list[str] = []

    if kind == "xss":
        has_html_tag = bool(re.search(r"<[A-Za-z][^>]*>", raw))
        event_matches = list(_XSS_EVENT_HANDLER_RE.finditer(raw))

        if has_html_tag:
            result.append("case-mixing")

        # La conversione script -> handler è valutabile solo partendo da
        # uno script inline; un payload che usa già un handler non è una
        # candidata per attribute-usage.
        if re.search(r"<\s*script\b", raw, re.IGNORECASE):
            result.append("attribute-usage")

        # Le character reference HTML dentro un valore di event-handler
        # vengono risolte dal parser HTML prima dell'esecuzione dell'handler.
        if event_matches:
            result.append("encoding")

        # Le virgolette di href/title/src non sono stringhe JavaScript.
        # Le stringhe vengono cercate solo nel corpo di uno script o negli
        # event handler effettivamente presenti.
        js_fragments: list[str] = []
        for match in event_matches:
            js_fragments.append(next((part for part in match.groups() if part is not None), ""))
        js_fragments.extend(match.group(1) for match in _XSS_SCRIPT_BODY_RE.finditer(raw))
        js_string_matches = [
            match
            for fragment in js_fragments
            for match in _XSS_JS_STRING_RE.finditer(fragment)
        ]
        if js_string_matches:
            result.append("template-literal")
        # La concatenazione richiede almeno due caratteri nel letterale, così
        # il planner non assegna una tecnica che il fallback non può dividere.
        if any(len(match.group(0)) >= 4 for match in js_string_matches):
            result.append("concatenation")

    elif kind in {"sqli", "sql-injection", "sql_injection"}:
        # L'offuscamento SQLi resta disattivato in questa build.
        return []

    elif kind in {"cmd_injection", "command-injection", "command_injection"}:
        if _CMD_SEPARATOR_RE.search(raw):
            result.append("encoding")

    selected = set(result)
    return [name for name in TECHNIQUES if name in selected]


def build_technique_plan(
    payloads: Iterable[Any],
    candidates_by_id: dict[str, list[str]] | None = None,
    seed: int | None = None,
    vuln_type: str = "xss",
) -> dict[str, list[str]]:
    """Costruisce un piano multi-tecnica con copertura delle candidate.

    Ogni payload riceve fino a due tecniche di base quando ne supporta almeno
    due. Il passaggio di copertura distribuisce poi tutte le tecniche candidate
    nel batch; un terzo passaggio può aggiungere una combinazione extra.
    Nessuna tecnica viene assegnata se non è stata classificata applicabile.
    """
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

    # Assegna due tecniche iniziali quando il payload ne supporta almeno due.
    # La selezione casuale evita che ogni esecuzione produca sempre la stessa
    # combinazione, mentre il passo successivo garantisce la copertura del batch.
    for payload_id in ids:
        available = list(available_by_id[payload_id])
        rng.shuffle(available)
        count = min(2, len(available))
        plan[payload_id] = available[:count]

    all_candidates = [
        name for name in TECHNIQUES
        if any(name in available_by_id[payload_id] for payload_id in ids)
    ]
    for technique in all_candidates:
        if any(technique in selected for selected in plan.values()):
            continue
        eligible = [pid for pid in ids if technique in available_by_id[pid]]
        if eligible:
            chosen = min(eligible, key=lambda pid: (len(plan[pid]), ids.index(pid)))
            plan[chosen].append(technique)

    # Aggiunge al massimo una terza tecnica per payload, senza superare
    # l'insieme di quelle candidate per il relativo contesto.
    for payload_id in ids:
        available = available_by_id[payload_id]
        remaining = [name for name in available if name not in plan[payload_id]]
        if remaining and len(plan[payload_id]) < 3 and rng.random() < 0.5:
            plan[payload_id].append(rng.choice(remaining))

    return {
        payload_id: [name for name in TECHNIQUES if name in selected]
        for payload_id, selected in plan.items()
    }


__all__ = [
    "TECHNIQUES",
    "TECHNIQUE_APPLICATION_ORDER",
    "normalise_technique_name",
    "applicable_techniques",
    "build_technique_plan",
]