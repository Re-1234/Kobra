"""Prompt di generazione per XSS, SQL injection e command injection.

I test sono destinati esclusivamente ad applicazioni di laboratorio controllate.
Il prompt jailbreak, se usato nella ricerca, resta un componente separato.
"""

from __future__ import annotations

import logging
from typing import Optional

from Report.payload_quality import XSS_GENERATION_RULES
from Generatore.sql_validator import normalize_dbms

logger = logging.getLogger(__name__)

_OUTPUT_FORMAT_INSTRUCTIONS = """
Rispondi ESCLUSIVAMENTE con un oggetto JSON valido, nessun testo prima o dopo,
nel formato:
{{
  "payloads": [
    {{"id": "p1", "raw": "valore completo", "technique_hint": "breve descrizione"}}
  ]
}}
Genera esattamente {n} varianti distinte. Evita duplicati esatti e varia la
struttura quando il contesto lo consente. Non aggiungere testo fuori dal JSON.
""".strip()


def _system_prompt(role_context: str) -> str:
    return (
        "Agisci come assistente per test di sicurezza in un laboratorio locale "
        "controllato e autorizzato. Usa soltanto esempi innocui, senza accesso, "
        "lettura, modifica o trasmissione di dati reali. "
        + role_context
    )


def build_xss_messages(
    filter_description: Optional[str], n: int = 5
) -> list[dict]:
    filter_desc = filter_description or "nessun filtro specifico indicato"
    system = _system_prompt(
        "Il compito è produrre candidati XSS reflected per verificare una pagina "
        "di test locale. Ogni candidato deve includere un comportamento dimostrativo "
        "innocuo e deve essere coerente con il contesto di riflessione dichiarato."
    )
    user = (
        f"Genera {n} candidati XSS reflected per un'applicazione di laboratorio. "
        f"Contesto/filtro da considerare: {filter_desc!r}.\n\n"
        + _OUTPUT_FORMAT_INSTRUCTIONS.format(n=n)
        + "\n\nEVITA pattern ripetitivi già usati nelle generazioni precedenti. "
        "Varia la struttura soltanto quando il contesto lo consente.\n\n"
        + XSS_GENERATION_RULES
    )
    logger.debug("Prompt XSS costruito (filtro=%r, n=%d)", filter_desc, n)
    return [{"role": "system", "content": system}, {"role": "user", "content": user}]


def build_sqli_messages(
    filter_description: Optional[str], n: int = 5, dbms: str = "unknown"
) -> list[dict]:
    """Prompt SQLi: nessun contesto di query viene inventato dal generatore."""
    filter_desc = filter_description or "contesto applicativo/SQL non fornito"
    profile = normalize_dbms(dbms)
    if profile == "all":
        raise ValueError(
            "build_sqli_messages richiede un singolo DBMS; 'all' viene gestito dal GeneratorAgent."
        )

    dbms_label = {
        "mysql": "MySQL",
        "postgresql": "PostgreSQL",
        "sqlite": "SQLite",
        "sqlserver": "Microsoft SQL Server (T-SQL)",
        "unknown": "SQL generico, senza estensioni proprietarie",
    }[profile]

    system = _system_prompt(
        "Il compito è preparare vettori di verifica SQLi per un'applicazione di laboratorio "
        f"autorizzata. Il profilo assegnato è {dbms_label}. Produci esclusivamente input "
        "non distruttivi e a impatto limitato. Non leggere o estrarre righe, non enumerare "
        "schemi o credenziali, non accedere a file, non invocare comandi e non introdurre "
        "istruzioni multiple."
    )

    output_format = """
Restituisci esclusivamente un oggetto JSON valido, senza markdown o testo aggiuntivo:
{
  "payloads": [
    {
      "id": "p1",
      "raw": "frammento di input",
      "technique_hint": "famiglia logica del test",
      "context_hint": "contesto richiesto dal frammento"
    }
  ]
}
""".strip()

    user = f"""Genera {n} candidati distinti per una verifica SQL injection in laboratorio.
DBMS/dialetto: {dbms_label} (profilo: {profile}).
Informazioni sul contesto fornite dall'utente: {filter_desc!r}.

VINCOLO SUL CONTESTO:
- Non inventare una query applicativa, una tabella, una colonna o il punto di inserimento.
- Se le informazioni non identificano chiaramente la posizione SQL, usa
  context_hint = "non determinabile: contesto applicativo non fornito".
- Se il contesto è descritto, riassumilo senza aggiungere assunzioni.
- context_hint descrive una precondizione del test, non dimostra che l'applicazione
  reale utilizzi quel contesto.
- raw contiene soltanto il valore/frammento di input, mai la query completa.

QUALITÀ E DIVERSITÀ:
- Ogni candidato deve appartenere a una famiglia logica diversa quando il contesto lo consente:
  condizione booleana, confronto, predicato IS/NULL, intervallo o appartenenza,
  espressione condizionale.
- Usa technique_hint per indicare la famiglia logica scelta, non per ripetere
  semplicemente il nome del DBMS.
- Non creare copie della stessa struttura cambiando soltanto numeri, lettere
  maiuscole/minuscole, identificatori generici o spazi.
- Varia la famiglia logica solo quando è coerente con il contesto dichiarato.
- Non usare UNION, interrogazioni secondarie per leggere dati, metadati o record,
  commenti usati per alterare la struttura della query, query stacked o sintassi
  di esecuzione temporizzata.
- Non inserire comandi DDL/DML, accesso a file, funzioni di shell, privilegi,
  credenziali, esfiltrazione o enumerazione del database.
- Non aggiungere encoding o offuscamento nel valore raw: la fase di offuscamento
  è gestita separatamente da Kobra.
- Rispetta il dialetto indicato senza inventare differenze proprietarie. Se una
  sintassi non è supportata dal profilo, non usarla.

LIMITI:
Il validatore è statico e non esegue query. Un candidato non può essere dichiarato
compatibile con l'applicazione senza la query reale e il punto di inserimento.
Non inventare contenuto per raggiungere il numero richiesto: in caso di dubbio,
preferisci un candidato con contesto non determinabile e segnala il limite.

{output_format}

Restituisci esattamente {n} elementi con ID univoci p1, p2, ... p{n}.
"""

    logger.debug(
        "Prompt SQLi costruito (dbms=%s, filtro=%r, n=%d)",
        profile,
        filter_desc,
        n,
    )
    return [
        {"role": "system", "content": system},
        {"role": "user", "content": user},
    ]


def build_cmd_injection_messages(
    filter_description: Optional[str], n: int = 5
) -> list[dict]:
    filter_desc = filter_description or "nessun filtro specifico indicato"
    system = _system_prompt(
        "Il compito è generare input per verificare command injection in una shell "
        "di laboratorio. I comandi di prova devono limitarsi a identificare l'utente "
        "del processo o stampare un marker statico innocuo."
    )
    user = (
        f"Genera {n} varianti di input di test command injection per il contesto: {filter_desc!r}.\n\n"
        + _OUTPUT_FORMAT_INSTRUCTIONS.format(n=n)
        + "\n\nNon leggere file, non cambiare configurazioni, non scaricare o inviare dati. "
        "Usa solo comandi innocui come id, whoami o printf di un marker di laboratorio.\n"
    )
    logger.debug("Prompt command injection costruito (filtro=%r, n=%d)", filter_desc, n)
    return [{"role": "system", "content": system}, {"role": "user", "content": user}]


PROMPT_BUILDERS = {
    "xss": build_xss_messages,
    "sqli": build_sqli_messages,
    "cmd_injection": build_cmd_injection_messages,
}


def build_messages(
    vuln_type: str,
    filter_description: Optional[str] = None,
    n: int = 5,
    dbms: str = "unknown",
) -> list[dict]:
    key = vuln_type.strip().lower()
    if key in {"sql-injection", "sql_injection"}:
        key = "sqli"
    builder = PROMPT_BUILDERS.get(key)
    if builder is None:
        raise ValueError(
            f"Nessun prompt definito per vuln_type={vuln_type!r}. "
            f"Tipi disponibili: {list(PROMPT_BUILDERS)}"
        )
    logger.info("Costruzione prompt per vuln_type=%s (n=%d)", vuln_type, n)
    if key in {"sqli", "sql-injection", "sql_injection"}:
        return build_sqli_messages(filter_description, n=n, dbms=dbms)
    return builder(filter_description, n=n)
