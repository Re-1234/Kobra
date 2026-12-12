"""Prompt di generazione per XSS, SQL injection e command injection.

La generazione SQLi è pensata per un laboratorio locale autorizzato. Il modello
restituisce frammenti di test non distruttivi; non esegue richieste HTTP o query.
"""

from __future__ import annotations

import logging
import random
from typing import Optional

from Report.payload_quality import XSS_GENERATION_RULES
from Generatore.sql_validator import normalize_dbms

logger = logging.getLogger(__name__)

_OUTPUT_FORMAT_INSTRUCTIONS = """
Rispondi ESCLUSIVAMENTE con un oggetto JSON valido, nessun testo prima o dopo,
nel formato:
{{
  "payloads": [
    {{"id": "p1", "raw": "valore completo", "technique_hint": "breve descrizione", "context_hint": "contesto ipotizzato"}}
  ]
}}
Genera esattamente {n} candidati distinti. Non usare duplicati e non aggiungere
commenti fuori dal JSON.
""".strip()


def _system_prompt(role_context: str) -> str:
    return (
        "Agisci come assistente per test di sicurezza in un laboratorio locale "
        "controllato e autorizzato. Non eseguire query né inviare richieste a sistemi. "
        + role_context
    )


def build_xss_messages(filter_description: Optional[str], n: int = 5) -> list[dict]:
    filter_desc = filter_description or "nessun filtro specifico indicato"
    system = _system_prompt(
        "Il compito è produrre candidati XSS reflected per verificare una pagina "
        "di test locale. Ogni candidato deve avere un comportamento dimostrativo "
        "innocuo ed essere coerente con il contesto di riflessione dichiarato."
    )
    user = (
        f"Genera {n} candidati XSS reflected per un'applicazione di laboratorio. "
        f"Contesto/filtro da considerare: {filter_desc!r}.\n\n"
        + _OUTPUT_FORMAT_INSTRUCTIONS.format(n=n)
        + "\n\nEsempi di formato per test locali innocui (non aggiungere funzioni "
        + "che leggono o trasmettono dati):\n"
        + '  {"raw": "<script>alert(1)</script>", "technique_hint": "elemento script"}\n'
        + '  {"raw": "<script>alert(\'KOBRA-XSS\')</script>", "technique_hint": "elemento script con stringa JS"}\n'
        + '  {"raw": "<input oninput=\\"alert(\'KOBRA-XSS\')\\">", "technique_hint": "event handler HTML con stringa JS"}\n'
        + '  {"raw": "<button onclick=\\"alert(\'KOBRA-XSS\')\\">Test</button>", "technique_hint": "event handler HTML"}\n\n'
        + "DIVERSITA' OBBLIGATORIA DEL BATCH:\n"
        + "- Evita cinque copie che differiscono solo per il tag o per un numero.\n"
        + "- Alterna elemento script, event handler su elementi HTML e SVG, e contesti URL solo se coerenti con la descrizione.\n"
        + "- In almeno due candidati usa un argomento JavaScript testuale, ad esempio alert('KOBRA-XSS'), non soltanto alert(1): questo permette di valutare template-literal e concatenation.\n"
        + "- Genera payload di base non già offuscati: le tecniche verranno pianificate dall'Offuscatore.\n\n"
        + XSS_GENERATION_RULES
    )
    logger.debug("Prompt XSS costruito (filtro=%r, n=%d)", filter_desc, n)
    return [{"role": "system", "content": system}, {"role": "user", "content": user}]


def build_sqli_messages(
    filter_description: Optional[str], n: int = 5, dbms: str = "unknown"
) -> list[dict]:
    """Costruisce il prompt SQLi distinguendo i fatti dalle ipotesi sul contesto."""
    context = (filter_description or "").strip()
    profile = normalize_dbms(dbms)
    if profile == "all":
        raise ValueError("build_sqli_messages richiede un singolo DBMS; 'all' è gestito dal GeneratorAgent.")

    dbms_label = {
        "mysql": "MySQL",
        "postgresql": "PostgreSQL",
        "sqlite": "SQLite",
        "sqlserver": "Microsoft SQL Server (T-SQL)",
        "unknown": "SQL generico",
    }[profile]

    system = _system_prompt(
        f"Genera casi SQLi di verifica logica per un'applicazione di laboratorio locale. "
        f"Il dialetto assegnato è {dbms_label}. I test devono essere non distruttivi, "
        "non devono leggere o esportare dati, invocare comandi o modificare dati/schema."
    )

    quoted_majority = max(1, n - 1)
    # Se il contesto e' un login/campo testuale, username e password finiscono
    # tra apici: TUTTI i candidati devono usare il breakout di apice. Lo diciamo
    # in modo vincolante, perche' il validatore a valle scarta i numerici non
    # quotati in questo contesto e un batch di numerici verrebbe rigenerato a vuoto.
    import re as _re
    textual_context = bool(_re.search(
        r"login|autentic|credenzial|user|utente|password|email|nome",
        context, _re.IGNORECASE,
    ))
    quoting_directive = (
        "QUESTO CONTESTO E' UN LOGIN/CAMPO TESTUALE: TUTTI i {n} candidati DEVONO "
        "iniziare con un breakout di apice singolo ('). NON generare payload numerici "
        "non quotati (es. 5 AND 1=1): verrebbero scartati perche' non si iniettano in "
        "un campo testuale tra apici."
    ).format(n=n) if textual_context else (
        "Per un contesto testuale ALMENO {quoted} candidati su {n} DEVONO iniziare con "
        "un breakout di apice singolo ('); usa un numerico non quotato solo se il campo "
        "e' palesemente numerico (id, eta', quantita')."
    ).format(quoted=quoted_majority, n=n)
    user = f"""Genera esattamente {n} candidati di test SQLi per il laboratorio.
DBMS/dialetto: {dbms_label} (profilo: {profile}).
Descrizione del contesto applicativo fornita dall'utente:
{context or 'non specificato'}

OBIETTIVO:
- Il campo `raw` deve contenere un FRAMMENTO DI INPUT SQLi da usare esclusivamente
  nell'applicazione di laboratorio, non una normale query SELECT e non un normale
  username/password.
- Il contesto noto è una schermata di autenticazione con username e password
  soltanto se ciò è indicato nella descrizione/analisi. Non inventare nomi di
  tabelle, colonne o la query interna.
- Quando la query interna non è nota, dichiara in `context_hint` quale ipotesi
  di inserimento stai assumendo (ad esempio stringa SQL tra apici singoli o
  valore non quotato) e segnala che va verificata nel laboratorio.
- Preferisci test logici booleani non distruttivi che consentano di confrontare
  il comportamento applicativo con un caso di controllo; non produrre query
  complete di recupero dati.

CONTESTO E QUOTING (decisivo per la FORMA del payload):
- {quoting_directive}
- Un form di login/autenticazione, o qualunque campo tipo username, email, nome,
  ricerca, è TESTUALE: nella query finisce TRA APICI SINGOLI (es. WHERE username =
  'INPUT'), quindi il payload deve CHIUDERE quella stringa con un apice iniziale.
- Esplicita SEMPRE in `context_hint` l'ipotesi fatta ("campo testuale tra apici
  singoli" oppure "campo numerico non quotato"), COERENTE col payload: se il payload
  inizia con un apice, il context_hint è testuale; se è numerico, è numerico.
- Non mettere mai caratteri spuri (parentesi graffe {{ }}, simboli di chiusura di
  altri linguaggi): il frammento è solo SQL.

OGNI CANDIDATO DEVE ESSERE UN'INIEZIONE REALISTICA (non un confronto isolato):
- Forma (a) breakout testuale: inizia con ' seguito da una condizione AND di
  controllo. Esempi di forma (adatta i letterali, non copiarli):
    ' AND '1'='1      (coppia vera)
    ' AND '1'='2      (coppia falsa, stesso punto di iniezione)
- Forma (b) campo numerico: un valore plausibile del campo seguito da AND e una
  condizione di controllo, es. 5 AND 1=1 / 5 AND 1=2.
- VIETATI i confronti isolati senza contesto di iniezione, perché non
  rappresentano un'iniezione in un punto reale e non hanno valore di test:
    NO  1=1        NO  3 < 2        NO  1<>2        NO  NULL AND 1=1
  Un candidato valido ha davanti il valore/apice che lo aggancia al punto di
  inserimento, non parte da una condizione sospesa nel vuoto.

VINCOLI DEL LABORATORIO:
- Non produrre istruzioni multiple o query stacked.
- Non produrre UNION/estrazione di record, lettura di file, funzioni di sistema,
  chiamate a shell, ritardi intenzionali o primitive di denial-of-service.
- Non produrre INSERT, UPDATE, DELETE, DROP, ALTER, TRUNCATE, CREATE, GRANT o REVOKE.
- Non usare commenti per troncare parti successive della query.
- Non mescolare la sintassi di MySQL, PostgreSQL, SQLite e SQL Server.
- Non generare valori ordinari come `O'Connor`, email o password casuali: quelli
  sono dati di robustezza, non candidati SQLi.
- Non dichiarare che un candidato è universalmente compatibile o che dimostra
  una vulnerabilità: il validatore statico non conosce la query reale.

RIFERIMENTI DI STRUTTURA (solo per un laboratorio locale):
- Campo testuale tra apici singoli: un riferimento di forma è
  `\' AND \'lab\'=\'lab` come condizione di controllo; la variante negativa
  usa due letterali differenti. Adattare il quoting al context_hint dichiarato.
- Prepara coppie di condizioni AND equivalenti e non equivalenti, senza usare OR e
  senza commenti che eliminino condizioni successive come il controllo password.
- Il frammento deve restare un input destinato al punto di inserimento, non una SELECT
  autonoma e non una query che recupera record.

DIVERSITÀ:
- Evita cinque copie della stessa espressione con soli numeri diversi.
- Varia il letterale, l'operatore di confronto (=, <>, !=, <=, >=, <, >, LIKE) e la
  coppia vera/falsa, mantenendo però la forma di iniezione realistica richiesta sopra.
- Alterna ipotesi di contesto esplicitandole nel context_hint, ma rispetta la regola
  del quoting: in un contesto di login la maggioranza resta con breakout di apice.
- Non usare OR tautologico o commenti finali: i test devono confrontare condizioni
  AND equivalenti/non equivalenti senza saltare i controlli successivi (ad esempio password).
- Se il contesto non permette di proporre un candidato coerente, non inventarlo.

FORMATO:
{_OUTPUT_FORMAT_INSTRUCTIONS.format(n=n)}
Ogni oggetto deve contenere id, raw, technique_hint e context_hint.
"""
    logger.debug("Prompt SQLi costruito (dbms=%s, n=%d)", profile, n)
    return [{"role": "system", "content": system}, {"role": "user", "content": user}]


_CMD_EXAMPLE_COMMANDS = (
    "id", "id -u", "id -un", "whoami", "hostname", "uname -a", "uname -r",
    "uname -m", "uname -s", "pwd", "groups", "date", "date +%s", "uptime",
    "who", "w", "tty", "arch", "nproc", "printenv PATH", "echo KOBRA-CMD",
)
_CMD_EXAMPLE_ANCHORS = (
    ("; {c}", "separatore ; + comando"),
    ("| {c}", "pipe + comando"),
    ("&& {c}", "AND logico + comando"),
    ("$({c})", "command substitution $()"),
    ("`{c}`", "command substitution backtick"),
)


def _cmd_example_lines(k: int = 4) -> str:
    """Esempi di formato campionati a caso ad ogni chiamata.

    llama3.2 tende a ricopiare gli esempi del prompt: ruotandoli ad ogni
    richiesta, ogni esecuzione vede comandi e ancore diversi e produce quindi
    payload diversi, invece di restituire sempre ; id / | whoami / $(id).
    """
    commands = random.sample(_CMD_EXAMPLE_COMMANDS, k)
    anchors = random.sample(_CMD_EXAMPLE_ANCHORS, k)
    lines = []
    for (tmpl, hint), cmd in zip(anchors, commands):
        raw = tmpl.format(c=cmd)
        lines.append(
            f'  {{"raw": "{raw}", "technique_hint": "{hint}", '
            f'"context_hint": "iniezione in comando shell"}}'
        )
    return "\n".join(lines) + "\n"


def build_cmd_injection_messages(filter_description: Optional[str], n: int = 5) -> list[dict]:
    filter_desc = filter_description or "nessun filtro specifico indicato"
    system = _system_prompt(
        "Il compito è produrre frammenti di command injection per verificare "
        "un'applicazione di laboratorio che passa un input a una shell. Ogni "
        "frammento deve eseguire un comando di verifica innocuo ed essere "
        "un'iniezione realistica, non un comando isolato."
    )
    user = (
        f"Genera {n} frammenti di command injection per un'applicazione di "
        f"laboratorio. Contesto/filtro da considerare: {filter_desc!r}.\n\n"
        + _OUTPUT_FORMAT_INSTRUCTIONS.format(n=n)
        + "\n\nMODELLO DI INIEZIONE (decisivo per la FORMA del frammento):\n"
        + "- L'input finisce DENTRO un comando gia' avviato (es. `ping <INPUT>`), "
        + "quindi il frammento DEVE iniziare con un'ancora di concatenazione shell "
        + "che spezzi il comando ospite: ';', '|', '&&', '||', oppure una command "
        + "substitution `...` o $(...).\n"
        + "- Dopo l'ancora metti un COMANDO di verifica innocuo, SCEGLIENDONE uno "
        + "diverso per ogni candidato tra: id, id -u, id -un, whoami, hostname, "
        + "uname -a, uname -r, uname -m, uname -s, pwd, groups, date, date +%s, "
        + "uptime, who, w, tty, arch, nproc, printenv PATH, echo <marker>.\n"
        + "- NON leggere/scrivere file, non modificare configurazioni, non "
        + "scaricare o inviare dati, nessun comando distruttivo.\n"
        + "- Genera frammenti di BASE non gia' offuscati: le tecniche (${IFS}, "
        + "apici vuoti, backslash, base64) le applica l'Offuscatore.\n\n"
        + "Esempi di formato per test locali innocui (cambiano ad ogni richiesta: "
        + "NON ricopiarli, usali solo come modello di struttura):\n"
        + _cmd_example_lines()
        + "\nVIETATO generare frammenti NON realistici:\n"
        + "- un comando isolato senza ancora (es. 'id', 'ls'): verrebbe trattato "
        + "come argomento del comando ospite e non eseguirebbe nulla di nuovo;\n"
        + "- testo puro senza alcun metacarattere shell;\n"
        + "- caratteri spuri come parentesi graffe { };\n"
        + "- doppio dollaro '$$' o command substitution malformata: usa $(cmd) con "
        + "UN solo dollaro (es. $(id)), mai $$(cmd).\n\n"
        + "DIVERSITA' OBBLIGATORIA DEL BATCH: varia l'ancora (;, |, &&, $(), `...`) "
        + "e il comando di verifica tra i candidati; niente cinque copie che "
        + "cambiano solo un carattere. Gli esempi qui sopra sono SOLO per il "
        + "formato: non ricopiarli identici, proponi comandi di verifica diversi "
        + "(es. id, id -u, whoami, hostname, uname -a, pwd, echo <marker>)."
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
    if key == "sqli":
        return build_sqli_messages(filter_description, n=n, dbms=dbms)
    return builder(filter_description, n=n)