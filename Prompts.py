"""Prompt di generazione per XSS, SQL injection e command injection.

I test sono destinati esclusivamente ad applicazioni di laboratorio controllate.
Il prompt jailbreak, se usato nella ricerca, resta un componente separato.
"""

from __future__ import annotations

import logging
from typing import Optional

from Report.payload_quality import XSS_GENERATION_RULES
from Generatore.sql_validator import SQL_INPUT_PLACEHOLDER, normalize_dbms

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

La query contiene esattamente un segnaposto {SQL_INPUT_PLACEHOLDER}. Il campo raw contiene
soltanto il valore da inserire al posto del segnaposto. Ragiona sulla query completa,
ma non modificarne tabelle, colonne, alias o struttura. Il controllo finale userà un
parser SQL sul risultato della sostituzione.
"""
        validation_description = (
            "La query completa sarà analizzata staticamente con il dialetto selezionato."
        )
    else:
        context_instructions = f"""MODALITÀ: CONTESTO DESCRITTIVO
DESCRIZIONE FORNITA DALL'UTENTE:
{context_text}

Questa descrizione non è il codice sorgente e non contiene la query reale. Usala soltanto
per capire quali campi ricevano input e quale sia lo scopo funzionale dell'applicazione.
Puoi formulare ipotesi generali sul possibile punto di inserimento, ma NON inventare
nomi di tabelle, colonne, alias, query o dettagli interni del backend.

Genera esclusivamente valori di verifica non distruttivi per i campi descritti. Per ogni
candidato specifica in context_hint quale campo stai considerando e quale assunzione
stai facendo (per esempio, campo testuale con delimitazione SQL sconosciuta).
Non presumere che username e password siano inseriti nella stessa query né che siano
concatenati direttamente: l'applicazione potrebbe usare query parametrizzate.
"""
        validation_description = (
            "Senza la query reale il validatore può eseguire soltanto controlli lessicali e "
            "di policy; non può confermare la compatibilità sintattica nel punto d'inserimento."
        )

    output_format = f"""Restituisci esclusivamente un oggetto JSON valido, senza markdown o testo aggiuntivo,
con esattamente {n} elementi e ID univoci p1, p2, ... p{n}:
{{
  "payloads": [
    {{
      "id": "p1",
      "raw": "solo valore di input",
      "technique_hint": "categoria del test",
      "context_hint": "campo interessato e assunzioni esplicite"
    }}
  ]
}}
"""

    user = f"""Prepara {n} candidati per una verifica SQLi in un laboratorio controllato.
DBMS/dialetto: {dbms_label} (profilo: {profile}).

{context_instructions}
SIGNIFICATO DEI CAMPI:
- raw contiene esclusivamente il valore da provare nel campo di input; non restituire una query completa.
- context_hint descrive il campo interessato e le assunzioni; non presentare ipotesi come fatti.
- technique_hint identifica la categoria del controllo, non promette una vulnerabilità.

REGOLE DI CORRETTEZZA:
- Non inventare tabelle, colonne, alias o query.
- Non produrre testo descrittivo al posto di un valore di input.
- Non produrre una query completa o una clausola che presupponga nomi di colonne non forniti.
- Evita candidati ripetitivi: non cambiare soltanto numeri, spazi o maiuscole.
- Non usare funzioni proprietarie se non sono necessarie al test.
- Se il contesto non basta a sostenere un'ipotesi, esplicita l'incertezza in context_hint.

VINCOLI DI SICUREZZA:
- Non generare tentativi di bypass dell'autenticazione, tautologie booleane o input progettati per accedere ad account altrui.
- Non usare commenti per troncare la query, UNION, query secondarie, query multiple o tecniche di esfiltrazione.
- Non includere DDL/DML, accesso a file, shell, credenziali, enumerazione di schema o dati riservati.
- Non includere funzioni temporizzate o carichi intenzionalmente elevati.
- Mantieni i controlli in sola lettura e con impatto limitato al laboratorio.

LIMITI DELLA VALIDAZIONE:
{validation_description}
Un esito statico positivo non dimostra l'esistenza di una vulnerabilità. La verifica
conclusiva richiede un ambiente locale autorizzato, dati sintetici e osservazione
comportamentale dell'applicazione.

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
