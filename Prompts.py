"""Prompt di generazione per XSS, SQL injection e command injection.

I test sono destinati esclusivamente ad applicazioni di laboratorio controllate.
Il prompt jailbreak, se usato nella ricerca, resta un componente separato.
"""

from __future__ import annotations

import logging
from typing import Optional

from Report.payload_quality import XSS_GENERATION_RULES
from Generatore.sql_validator import SQL_INPUT_PLACEHOLDER, normalize_dbms
from Generatore.Context_analyzer import analyze_application_context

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
    """Crea il prompt SQLi da una descrizione; la query con segnaposto è opzionale."""
    profile = normalize_dbms(dbms)
    context_text = (filter_description or "").strip()
    if not context_text:
        raise ValueError(
            "Per SQLi è obbligatorio descrivere il contesto applicativo e gli input da testare."
        )
    placeholder_count = context_text.count(SQL_INPUT_PLACEHOLDER)
    if placeholder_count not in {0, 1}:
        raise ValueError(
            f"La query opzionale deve contenere zero oppure un solo segnaposto {SQL_INPUT_PLACEHOLDER!r}."
        )
    query_mode = placeholder_count == 1

    if profile == "all":
        raise ValueError(
            "build_sqli_messages richiede un singolo DBMS; 'all' viene gestito dal GeneratorAgent."
        )
    if profile == "unknown":
        raise ValueError(
            "Per SQLi selezionare MySQL, PostgreSQL, SQLite, SQL Server oppure all."
        )

    dbms_label = {
        "mysql": "MySQL",
        "postgresql": "PostgreSQL",
        "sqlite": "SQLite",
        "sqlserver": "Microsoft SQL Server (T-SQL)",
    }[profile]

    system = _system_prompt(
        "Il compito è preparare verifiche SQLi non distruttive per un'applicazione di laboratorio "
        f"autorizzata. Il profilo assegnato è {dbms_label}. Non accedere a dati reali, "
        "non tentare di aggirare autenticazione o autorizzazioni e non modificare dati o schema."
    )

    if query_mode:
        context_instructions = f"""MODALITÀ: QUERY CONCRETA
QUERY DI LABORATORIO FORNITA DALL'UTENTE:
{context_text}

La query contiene esattamente un segnaposto {SQL_INPUT_PLACEHOLDER}. Il valore raw
è un dato di prova sintetico, non un frammento di SQL. Non tentare di alterare la
struttura della query, aggirare l'autenticazione o modificare dati.
"""
        validation_description = (
            "La query completa sarà analizzata staticamente. I valori sono dati di prova "
            "che devono restare letterali nella query."
        )
    else:
        analysis = analyze_application_context(context_text)
        context_instructions = f"""MODALITÀ: ANALISI DESCRITTIVA
DESCRIZIONE FORNITA DALL'UTENTE:
{context_text}

CONTESTO STRUTTURATO ESTRATTO (euristico):
{analysis.to_prompt_text()}

Produci codice SQL completo e parametrizzato coerente con l'operazione riconosciuta.
Non produrre username/password fittizi come risultato. Non inventare lo schema reale: se
usi nomi convenzionali di tabelle/colonne, dichiarali esplicitamente come assunzioni.
Per autenticazione, recupera l'hash della password usando lo username come parametro;
la verifica della password deve avvenire nell'applicazione tramite password hashing,
non confrontando la password in chiaro nella query.
"""
        validation_description = (
            "Il template viene controllato staticamente per essere una singola SELECT "
            "parametrizzata in sola lettura. Il parser non verifica lo schema o il DBMS reale."
        )

    if query_mode:
        output_format = f"""Restituisci esclusivamente JSON valido con esattamente {n} elementi:
{{
  \"payloads\": [{{\"id\": \"p1\", \"raw\": \"dato di test letterale\", \"technique_hint\": \"input robustness\", \"context_hint\": \"query-context\"}}]
}}
"""
        field_rules = (
            "raw contiene il dato sintetico da verificare nella query fornita; non deve alterare la struttura SQL."
        )
    else:
        output_format = f"""Restituisci esclusivamente JSON valido con un solo artefatto per questo DBMS:
{{
  \"payloads\": [{{\"id\": \"p1\", \"raw\": \"SELECT ... query parametrizzata ...\", \"artifact_type\": \"sql_statement\", \"technique_hint\": \"parameterized-query\", \"context_hint\": \"sql-artifact:parameterized-query\"}}]
}}
"""
        field_rules = (
            "raw contiene una query SQL completa e parametrizzata, non un valore da inserire nel form."
        )

    user = f"""Prepara un artefatto SQL per un laboratorio controllato.
DBMS/dialetto: {dbms_label} (profilo: {profile}).

{context_instructions}
SIGNIFICATO DEI CAMPI:
- {field_rules}
- context_hint distingue un template SQL da un dato di input.
- technique_hint descrive la natura dell'artefatto.

REGOLE DI CORRETTEZZA E SICUREZZA:
- Usa una singola istruzione SELECT parametrizzata; non concatenare direttamente input.
- Non generare login bypass, tautologie, commenti, UNION o estrazione di dati.
- Non includere DDL/DML, accesso a file, shell, credenziali reali o query multiple.
- Non presentare nomi convenzionali di schema come fatti noti.

LIMITI DELLA VALIDAZIONE:
{validation_description}
Un esito statico positivo non dimostra la sicurezza dell'intera applicazione.

{output_format}
"""
    logger.debug(
        "Prompt SQLi costruito (dbms=%s, modalità=%s, contesto=%r, n=%d)",
        profile,
        "query" if query_mode else "descrizione",
        context_text,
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
