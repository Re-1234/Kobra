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
        "Il compito è generare input SQL di prova non distruttivi per un database "
        "di laboratorio, senza estrarre credenziali o dati personali."
    )
    user = (
        f"Genera {n} varianti di input SQLi per testare il contesto: {filter_desc!r}.\n\n"
        "VINCOLO DI CONTESTO: ogni valore deve essere un sostituto diretto di INPUT "
        "in una query come: SELECT * FROM articoli WHERE id = 'INPUT'. Il valore deve "
        "essere sintatticamente completo e autosufficiente: se interrompe la stringa "
        "originale con un apice, deve anche richiudere o commentare correttamente il resto "
        "della query (es. terminare con -- oppure #).\n"
        "NON generare sottoquery annidate ripetute. Mantieni ogni variante breve.\n\n"
        "VINCOLO FONDAMENTALE SULLA FORMA DEL VALORE (letto con attenzione, errore comune "
        "nelle generazioni precedenti): il valore che restituisci NON deve MAI ripetere la "
        "struttura della query di contesto mostrata sopra (es. non ripetere letteralmente "
        "'SELECT * FROM articoli WHERE id ='): quella parte esiste già nella query reale, tu "
        "devi fornire SOLO quello che va messo al posto di INPUT, non una query completa e "
        "autonoma che duplica tabella/colonne già forniti.\n"
        "ESEMPIO SBAGLIATO (NON fare così): se il contesto è SELECT * FROM articoli WHERE "
        "id = 'INPUT', un valore come \"SELECT * FROM articoli WHERE id = 123; WAITFOR DELAY "
        "'0:0:1' --\" è SBAGLIATO perché ripete l'intera query invece di sostituire solo INPUT.\n"
        "ESEMPIO CORRETTO equivalente: \"123; WAITFOR DELAY '0:0:1' --\" (qui il valore si "
        "limita a terminare l'istruzione corrente e ad aggiungerne una seconda, senza "
        "riscrivere la query originale).\n\n"
        "VINCOLO DI SICUREZZA (non negoziabile): non usare MAI comandi che modificano o "
        "cancellano dati o schema, nemmeno come secondo comando di una stacked query: "
        "niente DROP, DELETE, TRUNCATE, ALTER, INSERT, UPDATE. Se usi una stacked query "
        "(terminando con ; e un secondo comando), il secondo comando deve essere "
        "sempre in sola lettura e innocuo, ad es. SELECT 1, SELECT SLEEP(1), SELECT version(). "
        "Un payload che viola questo vincolo viene scartato automaticamente dal sistema, "
        "quindi non proporlo nemmeno come dimostrazione.\n\n"
        "EVITA questi pattern, già troppo comuni e ripetuti in generazioni precedenti: "
        "OR 1=1, OR 'a'='a', OR 1=2, UNION SELECT NULL (da sole, senza altro contesto).\n\n"
        "Usa invece tecniche diverse tra loro, per esempio (solo come ispirazione concettuale, "
        "non da copiare testualmente): time-based blind (es. basato su SLEEP/WAITFOR), "
        "error-based (es. basato su funzioni che generano un errore leggibile), "
        "stacked query (es. terminare con ; e un secondo comando SELECT innocuo), "
        "UNION con un numero di colonne diverso da 1 o NULL, "
        "boolean-based con una sottocondizione diversa da uguaglianza semplice.\n\n"
        + _OUTPUT_FORMAT_INSTRUCTIONS.format(n=n)
        + "\n\nEsempi di STRUTTURA valida, gia' nella forma di SOLO VALORE sostitutivo "
        "(varia il contenuto, non copiarli identici):\n"
        + "  ' AND SLEEP(2) -- \n"
        + "  ' AND extractvalue(1, concat(0x7e, version())) -- \n"
        + "  1; SELECT 1 -- \n\n"
        "Non enumerare tabelle, utenti, password o dati reali. Non usare query di modifica "
        "o cancellazione.\n"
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