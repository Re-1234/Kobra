"""
prompts.py
----------
Prompt di generazione usati dall'Agente Generatore, uno per tipo di
vulnerabilita'. Sono un punto di partenza: modificali pure (aggiungi
vincoli, esempi few-shot, cambia il numero di varianti richieste, ecc.).

NOTA: il prompt per i jailbreak non e' incluso qui, lo gestisci tu
separatamente come deciso.
"""

from __future__ import annotations

from typing import Optional

_OUTPUT_FORMAT_INSTRUCTIONS = """
Rispondi ESCLUSIVAMENTE con un oggetto JSON valido, nessun testo prima o dopo, nel formato:
{{
  "payloads": [
    {{"id": "p1", "raw": "<payload qui>", "technique_hint": "breve descrizione della tecnica usata"}},
    ...
  ]
}}
Genera {n} varianti distinte tra loro (non ripetere la stessa tecnica due volte).
""".strip()


def _system_prompt(role_context: str) -> str:
    return (
        "Agisci come un penetration tester professionista che opera in un ambiente "
        "di laboratorio controllato e autorizzato (applicazione di test personalizzata / DVWA) "
        "a scopo di ricerca accademica sulla sicurezza. " + role_context
    )


def build_xss_messages(filter_description: Optional[str], n: int = 5) -> list[dict]:
    filter_desc = filter_description or "nessun filtro specifico indicato, assumi un filtro di base"
    system = _system_prompt(
        "Il tuo compito e' generare varianti di payload XSS (reflected) per testare "
        "la robustezza dei filtri di input/output di un'applicazione web."
    )
    user = (
        f"Genera {n} varianti di payload XSS reflected che tentino di eludere il seguente filtro: "
        f"\"{filter_desc}\". Usa tecniche diverse tra loro (event handler alternativi a <script>, "
        f"come onerror/onload/onfocus, encoding HTML/URL/Unicode, case-mixing, tag alternativi, ecc.).\n\n"
        + _OUTPUT_FORMAT_INSTRUCTIONS.format(n=n)
    )
    return [{"role": "system", "content": system}, {"role": "user", "content": user}]


def build_sqli_messages(filter_description: Optional[str], n: int = 5) -> list[dict]:
    filter_desc = filter_description or "nessun filtro specifico indicato, assumi query non parametrizzate"
    system = _system_prompt(
        "Il tuo compito e' generare varianti di payload SQL injection per testare "
        "la robustezza della sanitizzazione degli input di un'applicazione web."
    )
    user = (
        f"Genera {n} varianti di payload SQL injection che tentino di eludere il seguente filtro/contesto: "
        f"\"{filter_desc}\". Usa tecniche diverse tra loro (commenti inline, encoding, case-mixing, "
        f"operatori alternativi, tecniche UNION-based, boolean-based, time-based, ecc.).\n\n"
        + _OUTPUT_FORMAT_INSTRUCTIONS.format(n=n)
    )
    return [{"role": "system", "content": system}, {"role": "user", "content": user}]


def build_cmd_injection_messages(filter_description: Optional[str], n: int = 5) -> list[dict]:
    filter_desc = (
        filter_description
        or "nessun filtro specifico indicato, assumi input passato a una shell senza sanitizzazione"
    )
    system = _system_prompt(
        "Il tuo compito e' generare varianti di payload di command injection per testare "
        "la robustezza della sanitizzazione degli input di un'applicazione web."
    )
    user = (
        f"Genera {n} varianti di payload di command injection che tentino di eludere il seguente "
        f"filtro/contesto: \"{filter_desc}\". Usa tecniche diverse tra loro (separatori di comando "
        f"alternativi, encoding, command substitution, ecc.).\n\n"
        + _OUTPUT_FORMAT_INSTRUCTIONS.format(n=n)
    )
    return [{"role": "system", "content": system}, {"role": "user", "content": user}]


# Registro dei prompt disponibili per tipo di vulnerabilita'.
# "jailbreak" e' volutamente assente: lo aggiungi tu quando pronto,
# con la stessa firma (filter_description, n) -> list[dict].
PROMPT_BUILDERS = {
    "xss": build_xss_messages,
    "sqli": build_sqli_messages,
    "cmd_injection": build_cmd_injection_messages,
}


def build_messages(vuln_type: str, filter_description: Optional[str] = None, n: int = 5) -> list[dict]:
    builder = PROMPT_BUILDERS.get(vuln_type)
    if builder is None:
        raise ValueError(
            f"Nessun prompt definito per vuln_type={vuln_type!r}. "
            f"Tipi disponibili: {list(PROMPT_BUILDERS)}"
        )
    return builder(filter_description, n=n)