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
    # Tecniche specifiche SQLi (inapplicabili all'XSS: applicable_techniques
    # non le propone mai per vuln_type=xss, quindi l'XSS resta invariato).
    "inline-comment",
    "whitespace",
    # Tecniche specifiche command injection (shell). Nomi propri per non
    # confondersi con encoding XSS/SQLi: cmd-encoding incapsula il comando in
    # base64 decodificato a runtime, le altre sono trasformazioni lessicali che
    # la shell annulla prima di eseguire (${IFS} al posto dello spazio, apici
    # vuoti c''at, backslash ca\\t). Il case-mixing NON e' applicabile: i
    # comandi Linux sono case-sensitive.
    "cmd-encoding",
    "ifs-substitution",
    "quote-insertion",
    "backslash-insertion",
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
    # SQLi: commenti e whitespace prima di encoding. encoding resta ultimo
    # anche per SQLi, cosi' opera sul testo gia' trasformato e la validazione
    # avviene sulla forma decodificata (il web server decodifica prima di SQL).
    "inline-comment",
    "whitespace",
    "encoding",
    # Command injection: cmd-encoding PER PRIMA, cosi' le trasformazioni
    # lessicali successive agiscono sullo scaffold (echo/base64/sh) senza dover
    # ritrovare il comando originale, e _cmd_decode le inverte comunque in
    # qualunque ordine. Le tre lessicali seguono.
    "cmd-encoding",
    "ifs-substitution",
    "quote-insertion",
    "backslash-insertion",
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
    "inline comment": "inline-comment",
    "inline_comment": "inline-comment",
    "comment": "inline-comment",
    "comments": "inline-comment",
    "white space": "whitespace",
    "white-space": "whitespace",
    "white_space": "whitespace",
    "spacing": "whitespace",
    # Command injection
    "cmd-encoding": "cmd-encoding",
    "cmd_encoding": "cmd-encoding",
    "command-encoding": "cmd-encoding",
    "base64": "cmd-encoding",
    "ifs": "ifs-substitution",
    "ifs-substitution": "ifs-substitution",
    "ifs_substitution": "ifs-substitution",
    "quote-insertion": "quote-insertion",
    "quote_insertion": "quote-insertion",
    "quoting": "quote-insertion",
    "backslash-insertion": "backslash-insertion",
    "backslash_insertion": "backslash-insertion",
    "backslash": "backslash-insertion",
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
# Parole chiave SQL usate per decidere se un frammento ha struttura su cui
# agganciare case-mixing / commenti inline.
_SQL_KEYWORD_RE = re.compile(
    r"\b(and|or|union|select|where|null|not|is|like|between|in|exists|case|"
    r"when|then|having|order|by|group|from|as|limit|offset|true|false|"
    r"distinct|join|on|asc|desc)\b",
    re.IGNORECASE,
)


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
        # Tecniche SQLi: trasformazioni lessicali che il SQLiValidator continua
        # ad accettare (il masker neutralizza i commenti, la struttura e'
        # riconosciuta case-insensitive) oppure che restano valide sulla forma
        # decodificata (encoding). Si propongono in base alla struttura.
        has_keyword = bool(_SQL_KEYWORD_RE.search(raw))
        has_space = " " in raw
        if has_keyword:
            result.append("case-mixing")
        # Un commento /**/ si puo' inserire se c'e' un confine tra token
        # (una keyword o uno spazio) su cui agganciarlo.
        if has_keyword or has_space:
            result.append("inline-comment")
        # whitespace alternativo richiede almeno uno spazio letterale da sostituire.
        if has_space:
            result.append("whitespace")
        # encoding: serve almeno una lettera o uno spazio da percent-encodare.
        if re.search(r"[A-Za-z ]", raw):
            result.append("encoding")

    elif kind in {"cmd_injection", "command-injection", "command_injection"}:
        # Tecniche shell deterministiche. Si propongono in base alla struttura
        # del frammento; _cmd_decode (nella lib di offuscamento) le inverte tutte,
        # quindi la validazione avviene sulla forma de-offuscata.
        has_letters = bool(re.search(r"[A-Za-z]{2,}", raw))
        has_space = " " in raw
        # cmd-encoding: serve un prefisso separatore (;, |, ||, &&) seguito da un
        # comando semplice da incapsulare in base64.
        if re.search(r"^\s*(?:;|\|\||&&|\|)\s+\S", raw) and "base64 -d" not in raw:
            result.append("cmd-encoding")
        # ${IFS} sostituisce uno spazio letterale.
        if has_space:
            result.append("ifs-substitution")
        # apici vuoti / backslash si agganciano a una parola di almeno due lettere.
        if has_letters:
            result.append("quote-insertion")
            result.append("backslash-insertion")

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