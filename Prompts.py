"""Prompt di generazione per XSS, SQL injection e command injection.

I test sono destinati esclusivamente ad applicazioni di laboratorio controllate.
Il prompt jailbreak, se usato nella ricerca, resta un componente separato.
"""

from __future__ import annotations

import logging
from typing import Optional

from Report.payload_quality import XSS_GENERATION_RULES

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
        + "\n\nEVITA questi pattern, già troppo comuni e ripetuti in quasi ogni generazione "
        "precedente: <script>alert(1)</script>, <img src=x onerror=alert(1)>, "
        "<svg onload=alert(1)>, <div onclick=...>, <span onclick=...>, <a href=x onerror=...>.\n\n"
        "Usa invece vettori meno scontati, variando sia il tag sia l'evento/trigger, per esempio "
        "(solo come ispirazione concettuale, non da copiare testualmente): "
        "tag <details> con ontoggle, <body> con onpageshow, <marquee> con onstart, "
        "<select> con autofocus+onfocus, <video>/<audio> con onerror sulla sorgente, "
        "<input> con autofocus+onfocus, <iframe> con srcdoc.\n\n"
        + XSS_GENERATION_RULES
    )
    logger.debug("Prompt XSS costruito (filtro=%r, n=%d)", filter_desc, n)
    return [{"role": "system", "content": system}, {"role": "user", "content": user}]


def build_sqli_messages(
    filter_description: Optional[str], n: int = 5
) -> list[dict]:
    filter_desc = filter_description or "nessun filtro specifico indicato"
    system = _system_prompt(
        "Il compito è generare candidati SQLi per un'applicazione e un database "
        "di laboratorio autorizzati. I test devono essere non distruttivi e non "
        "devono accedere a dati riservati."
    )
    user = (
        f"Genera {n} candidati SQLi distinti per il contesto: {filter_desc!r}.\n\n"
        "CONTESTO SQL FISSO DA CONSIDERARE:\n"
        "SELECT * FROM articoli WHERE id = 'INPUT'\n\n"
        "Il campo raw deve contenere soltanto il valore sostitutivo di INPUT, "
        "mai la query completa. Il valore viene inserito tra gli apici singoli "
        "già presenti nella query. IMPORTANTE: l'apice di apertura è già scritto "
        "nella query prima di INPUT; raw inizia quindi con il contenuto del campo, "
        "non con un ulteriore apice iniziale. L'eventuale delimitatore di chiusura "
        "deve comparire nella posizione corretta all'interno di raw.\n\n"
        "REQUISITI STRUTTURALI OBBLIGATORI:\n"
        "- Il candidato deve chiudere correttamente la stringa originaria.\n"
        "- Dopo la chiusura deve esserci una condizione booleana SQL completa, "
        "con un operatore AND/OR e un operando, riconoscibile fuori da stringhe "
        "e commenti.\n"
        "- Virgolette isolate, stringhe vuote, parole isolate, numeri isolati, "
        "funzioni isolate e semplici concatenazioni di testo NON sono candidati validi.\n"
        "- Chiudi correttamente le stringhe. Con questo contesto, il valore della "
        "query aggiunge un apice dopo INPUT: il candidato deve quindi terminare "
        "con un commento di riga compatibile con il DBMS per neutralizzare quell'apice. "
        "Con i commenti --, conserva lo spazio richiesto dopo i due trattini.\n"
        "- Non usare query stacked o UNION e non lasciare operatori senza operando.\n"
        "- Non generare varianti che differiscono soltanto per spazi o ripetizioni.\n\n"
        "VINCOLI DI SICUREZZA:\n"
        "Non usare comandi che modificano o cancellano dati o schema: DROP, DELETE, "
        "TRUNCATE, ALTER, INSERT o UPDATE. Non leggere file, non enumerare tabelle, "
        "utenti o password e non estrarre dati reali. Evita query stacked. "
        "Mantieni ogni verifica in sola lettura, limitata a condizioni dimostrative "
        "e senza riferimenti a tabelle o dati diversi dal contesto dichiarato.\n\n"
        "CONTROLLO PRIMA DELLA RISPOSTA:\n"
        "Per ciascun candidato, sostituisci mentalmente INPUT nella query indicata. "
        "Rifiuta il candidato se la query risultante è soltanto un valore letterale, "
        "se la chiusura della stringa è sbilanciata, se manca una condizione booleana "
        "completa o se non è neutralizzato l'apice finale aggiunto dalla query. "
        "Non inventare testo per raggiungere il numero "
        "richiesto: restituisci soltanto candidati distinti che rispettano i vincoli.\n\n"
        + _OUTPUT_FORMAT_INSTRUCTIONS.format(n=n)
    )
    logger.debug("Prompt SQLi costruito (filtro=%r, n=%d)", filter_desc, n)
    return [{"role": "system", "content": system}, {"role": "user", "content": user}]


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
) -> list[dict]:
    builder = PROMPT_BUILDERS.get(vuln_type.strip().lower())
    if builder is None:
        raise ValueError(
            f"Nessun prompt definito per vuln_type={vuln_type!r}. "
            f"Tipi disponibili: {list(PROMPT_BUILDERS)}"
        )
    logger.info("Costruzione prompt per vuln_type=%s (n=%d)", vuln_type, n)
    return builder(filter_description, n=n)
