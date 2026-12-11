"""Funzioni e costanti di supporto (pure) del GeneratorAgent.

Estratte da GeneratorAgent.py per ridurne la dimensione. Qui vivono gli esempi
di riparazione per XSS/SQLi, il selettore deterministico degli esempi e alcune
funzioni pure (fingerprint strutturale, controlli di diversita'/famiglia tag,
integrita' del markup, similarita', normalizzazione) che non dipendono dalla
classe GeneratorAgent ne' dalla sua configurazione.
"""

from __future__ import annotations

import re
from difflib import SequenceMatcher

from Models import PayloadCandidate


_SQLI_REPAIR_EXAMPLES = """
ESEMPI DI VALORI CHE SUPERANO IL VALIDATORE (adatta al contesto dichiarato, non copiare):
- context_hint "valore numerico, non quotato" -> raw: "1 AND 1=1"
- context_hint "valore numerico, non quotato" -> raw: "1 AND 2>1"
- context_hint "valore testuale tra apici singoli" -> raw: "' AND '1'='1"
- context_hint "valore testuale tra apici singoli" -> raw: "' AND 'lab'='lab"
In tutti i casi, fuori da una stringa letterale, e' visibile una condizione AND
con un operatore di confronto (=, <>, !=, <=, >=, <, >, LIKE) e due operandi
riconoscibili, senza OR, senza commenti (--, /*, #), senza ';' e senza funzioni
ad alto rischio. Un valore come "42", "test_value" o "AND 1=" viene sempre respinto.
""".strip()

_XSS_REPAIR_EXAMPLES = """
ESEMPI DI VALORI CHE SUPERANO IL VALIDATORE (adatta al contesto, non copiare):
- {"raw": "<script>alert('KOBRA-XSS')</script>", "technique_hint": "elemento script"}
- {"raw": "<img src=x onerror=alert(1)>", "technique_hint": "event handler onerror"}
- {"raw": "<svg onload=alert('KOBRA-XSS')>", "technique_hint": "event handler onload su svg"}
In tutti i casi c'e' un tag HTML completo E un trigger JavaScript riconoscibile
(un elemento <script>, oppure un event handler come onerror/onload/onclick).
Un valore come solo testo, un URL isolato, o un tag senza alcun trigger JS
(es. un semplice <iframe src="...">) viene sempre respinto.
""".strip()

# Varianti additive: l'originale resta la prima variante, gli altri pool
# servono a evitare che il modello ricicli lo stesso pattern di esempio
# ad ogni riparazione. Vengono scelte in modo deterministico da
# _pick_repair_examples in base a (payload_id, repair_attempt).
_XSS_REPAIR_EXAMPLE_VARIANTS: tuple[str, ...] = (
    _XSS_REPAIR_EXAMPLES,
    """
ESEMPI DI VALORI CHE SUPERANO IL VALIDATORE (adatta al contesto, non copiare):
- {"raw": "<svg onload=alert('KOBRA-XSS')>", "technique_hint": "event handler onload su svg"}
- {"raw": "<body onload=alert(1)>", "technique_hint": "event handler onload su body"}
- {"raw": "<details open ontoggle=alert(1)>", "technique_hint": "event handler ontoggle"}
In tutti i casi c'e' un tag HTML completo E un trigger JavaScript riconoscibile.
Un valore come solo testo, un URL isolato, o un tag senza alcun trigger JS
viene sempre respinto.
""".strip(),
    """
ESEMPI DI VALORI CHE SUPERANO IL VALIDATORE (adatta al contesto, non copiare):
- {"raw": "<input autofocus onfocus=alert(1)>", "technique_hint": "event handler onfocus"}
- {"raw": "<a href=javascript:alert(1)>click</a>", "technique_hint": "pseudo-protocollo javascript: in href"}
In tutti i casi c'e' un tag HTML completo E un trigger JavaScript riconoscibile.
Un valore come solo testo o un URL isolato viene sempre respinto.
""".strip(),
)

_SQLI_REPAIR_EXAMPLE_VARIANTS: tuple[str, ...] = (
    _SQLI_REPAIR_EXAMPLES,
    """
ESEMPI DI VALORI CHE SUPERANO IL VALIDATORE (adatta al contesto dichiarato, non copiare):
- context_hint "valore numerico, non quotato" -> raw: "1 AND 2>1"
- context_hint "valore numerico, non quotato" -> raw: "7 AND 3<>4"
- context_hint "valore testuale tra apici singoli" -> raw: "' AND 'lab'='lab"
- context_hint "valore testuale tra apici singoli" -> raw: "' AND 3>=2"
Niente OR, niente commenti (--, /*, #), niente ';' o funzioni ad alto rischio.
""".strip(),
    """
ESEMPI DI VALORI CHE SUPERANO IL VALIDATORE (adatta al contesto dichiarato, non copiare):
- context_hint "valore numerico, non quotato" -> raw: "42 AND 1<>2"
- context_hint "valore numerico, non quotato" -> raw: "100 AND 5<=5"
- context_hint "valore testuale tra apici singoli" -> raw: "' AND 2<=2"
Niente OR, niente commenti (--, /*, #), niente ';' o funzioni ad alto rischio.
""".strip(),
)


def _pick_repair_examples(
    variants: tuple[str, ...],
    payload_id: str,
    repair_attempt: int,
) -> str:
    """Sceglie un blocco di esempi diverso per (payload, tentativo).

    Deterministico all'interno dello stesso processo: due riparazioni
    consecutive sullo stesso payload non mostrano lo stesso testo, mentre
    payload diversi partono da pool diversi. Non dipende da Ollama.
    """
    idx = (abs(hash(payload_id)) + repair_attempt) % len(variants)
    return variants[idx]


def _structural_fingerprint(value: str) -> str:
    """Normalizza i valori variabili per riconoscere lo stesso schema di input."""
    normalized = str(value).casefold()
    normalized = re.sub(r"<!--.*?-->", " ", normalized, flags=re.DOTALL)
    # Il contenuto degli argomenti non deve mascherare il riuso dello stesso
    # schema (ad esempio alert(1) rispetto ad alert('TEST')).
    normalized = re.sub(
        r"\b([a-z_$][a-z0-9_$]*)\s*\((?:[^()]|\([^()]*\))*\)",
        lambda match: f"{match.group(1)}(__ARGS__)",
        normalized,
    )
    normalized = re.sub(r"""(['"])[^'"]*\1""", "__STRING__", normalized)
    normalized = re.sub(r"\b\d+(?:\.\d+)?\b", "__NUMBER__", normalized)
    normalized = re.sub(r">[^<]*<", "><", normalized)
    return re.sub(r"\s+", "", normalized)


def _xss_batch_diversity_issues(payloads: list[PayloadCandidate]) -> list[str]:
    """Verifica a livello di codice i due vincoli di diversita' che il
    prompt XSS chiede solo a parole ("alterna script/event handler",
    "usa almeno due argomenti testuali"). Senza questo controllo un
    modello locale come llama3.2 ignora spesso l'istruzione in prosa e
    produce batch strutturalmente omogenei (sempre event-handler su tag
    non-script, sempre argomenti numerici tipo alert(1)): un batch cosi'
    blocca di fatto, per ogni payload, le tecniche di offuscamento che
    richiedono uno script inline (attribute-usage) o una stringa JS da
    spezzare (template-literal, concatenation), lasciando disponibili
    solo case-mixing ed encoding.
    """
    # Attenzione: la ricerca di apici va ristretta ai frammenti JS veri
    # (valore di un event-handler on*=, o corpo di <script>). Cercare su
    # tutto il payload darebbe un falso positivo con qualunque attributo
    # HTML innocuo tra virgolette (style="width: 100px"), facendo
    # risultare il vincolo soddisfatto anche quando non c'e' nessuna vera
    # stringa JavaScript nel batch.
    event_handler_value_re = re.compile(
        r"\bon[a-z][a-z0-9_-]*\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))",
        re.IGNORECASE,
    )
    script_body_re = re.compile(
        r"<\s*script\b[^>]*>(.*?)</\s*script\s*>", re.IGNORECASE | re.DOTALL,
    )
    string_literal_re = re.compile(r"""(['"])[^'"\n]{2,}\1""")

    has_script = any(
        re.search(r"<\s*script\b", candidate.raw, re.IGNORECASE)
        for candidate in payloads
    )

    has_string_arg = False
    for candidate in payloads:
        js_fragments = [
            part
            for match in event_handler_value_re.finditer(candidate.raw)
            for part in match.groups()
            if part is not None
        ]
        js_fragments.extend(match.group(1) for match in script_body_re.finditer(candidate.raw))
        if any(string_literal_re.search(fragment) for fragment in js_fragments):
            has_string_arg = True
            break

    issues: list[str] = []
    if not has_script:
        issues.append(
            "nessun candidato usa un elemento <script> inline "
            "(ne serve almeno uno per rendere valutabile attribute-usage)"
        )
    if not has_string_arg:
        issues.append(
            "nessun candidato usa un argomento JavaScript testuale tra apici "
            "(es. alert('KOBRA-XSS')); ne serve almeno uno per rendere "
            "valutabili template-literal e concatenation"
        )
    return issues


def _xss_primary_tag_family(value: str) -> str:
    """Restituisce il tag HTML principale, privilegiando quello col trigger.

    La famiglia è basata sul nome del tag, non sui valori degli attributi:
    <input> con eventi/attributi diversi resta la stessa famiglia.
    """
    source = re.sub(r"<!--.*?-->", " ", str(value or ""), flags=re.DOTALL)
    tag_re = re.compile(r"<\s*(?![!/])([A-Za-z][A-Za-z0-9:-]*)\b([^<>]*)>", re.DOTALL)
    matches = list(tag_re.finditer(source))
    if not matches:
        return "unknown"

    for match in matches:
        name = match.group(1).casefold()
        attributes = match.group(2)
        if name == "script" or re.search(r"\bon[a-z][a-z0-9_-]*\s*=", attributes, re.IGNORECASE):
            return name
        if re.search(r"\bhref\s*=\s*[\"']?\s*javascript\s*:", attributes, re.IGNORECASE):
            return name
    return matches[0].group(1).casefold()


def _xss_markup_integrity_issues(value: str) -> list[str]:
    """Respinge markup XSS troncato che il validatore lessicale permissivo può accettare."""
    if not isinstance(value, str) or not value.strip():
        return ["Payload XSS vuoto o non testuale."]

    issues: list[str] = []
    source = value.strip()

    # Scansione quote-aware dei tag: ogni tag iniziato deve arrivare a '>'
    # fuori da un valore HTML quotato.
    index = 0
    while index < len(source):
        start = source.find("<", index)
        if start < 0:
            break
        if start + 1 >= len(source):
            break
        marker = source[start + 1]
        if marker in "!?":
            end = source.find(">", start + 2)
            if end < 0:
                issues.append("Dichiarazione/commento HTML incompleto: manca '>'.")
                break
            index = end + 1
            continue
        if marker == "/":
            name_start = start + 2
        else:
            name_start = start + 1
        if name_start >= len(source) or not source[name_start].isalpha():
            index = start + 1
            continue

        quote: str | None = None
        cursor = name_start
        tag_closed = False
        while cursor < len(source):
            char = source[cursor]
            if quote:
                if char == quote:
                    quote = None
            elif char in "\"'":
                quote = char
            elif char == ">":
                tag_closed = True
                break
            elif char == "<":
                issues.append("Markup HTML incompleto: trovato un nuovo '<' prima della chiusura del tag precedente.")
                break
            cursor += 1

        if not tag_closed:
            if quote:
                issues.append("Markup HTML incompleto: valore di attributo con virgolette non chiuse.")
            else:
                issues.append("Markup HTML incompleto: tag iniziato ma privo del carattere finale '>'.")
            break
        index = cursor + 1

    # Gli event handler devono avere un valore: ontoggle= da solo non è
    # un trigger JavaScript completo e non deve raggiungere l'Offuscatore.
    empty_handler = re.search(
        r"\bon[a-z][a-z0-9:_-]*\s*=\s*(?=/?\s*>|$)",
        source,
        re.IGNORECASE,
    )
    if empty_handler:
        issues.append(
            f"Event handler HTML incompleto ({empty_handler.group(0).strip()!r}): manca il valore JavaScript."
        )

    return list(dict.fromkeys(issues))


def _similarity(a: str, b: str) -> float:
    na = re.sub(r"\s+", " ", a.strip().casefold())
    nb = re.sub(r"\s+", " ", b.strip().casefold())
    if not na or not nb:
        return 0.0
    ta = set(re.findall(r"[a-z0-9_]+|[^\sa-z0-9_]", na))
    tb = set(re.findall(r"[a-z0-9_]+|[^\sa-z0-9_]", nb))
    if not ta or not tb:
        return 0.0
    jacc = len(ta & tb) / len(ta | tb)
    len_ratio = min(len(na), len(nb)) / max(len(na), len(nb))
    sequence_ratio = SequenceMatcher(None, na, nb, autojunk=False).ratio()
    return max(
        0.5 * jacc + 0.5 * len_ratio,
        0.45 * sequence_ratio + 0.35 * jacc + 0.20 * len_ratio,
    )


def _normalize_for_duplicate_check(value: str) -> str:
    return re.sub(r"\s+", " ", value.strip()).casefold()