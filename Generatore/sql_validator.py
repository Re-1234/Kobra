"""Validazione statica preliminare di candidati SQLi per più dialetti.

Il validatore non esegue query e non dimostra che un input produca una SQL
Injection nell'applicazione bersaglio. Senza conoscere la query che incorpora
l'input, quote e delimitatori possono essere intenzionalmente aperti o chiusi
nel contesto esterno: per questo non viene richiesto che il frammento raw sia
una query autonoma o abbia virgolette bilanciate da solo.

I controlli sono conservativi e orientati a:
- rifiutare input vuoti o privi di struttura SQL riconoscibile;
- bloccare istruzioni che modificano dati/schema e primitive ad alto rischio;
- segnalare alcuni costrutti incompatibili con il DBMS selezionato;
- individuare duplicati all'interno dello stesso profilo DBMS.

La compatibilità effettiva richiede la query e il DBMS reali.

NOTA SU "BREAKOUT" (payload che iniziano con un apice): un frammento come
"1' OR '1'='1" è il classico payload SQLi, pensato per essere sostituito in
un contesto gia' tra apici (es. WHERE x = 'INPUT'). Il primo apice nel
frammento, in quel contesto, CHIUDE la stringa del template esterno, non ne
apre una nuova. Un masker che assume sempre "il primo apice apre" interpreta
male questi payload, mascherando parole chiave come OR dentro quella che
crede essere una stringa innocua. Per questo _assess_structure prova due
letture (apertura normale e chiusura-breakout) e accetta se almeno una delle
due mostra struttura SQL valida.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

DBMS_PROFILES: tuple[str, ...] = ("mysql", "postgresql", "sqlite", "sqlserver")
DBMS_ALIASES = {
    "all": "all",
    "unknown": "unknown",
    "sconosciuto": "unknown",
    "mysql": "mysql",
    "my_sql": "mysql",
    "postgres": "postgresql",
    "postgresql": "postgresql",
    "pgsql": "postgresql",
    "sqlite": "sqlite",
    "sqlite3": "sqlite",
    "sqlserver": "sqlserver",
    "sql_server": "sqlserver",
    "mssql": "sqlserver",
    "sql server": "sqlserver",
}

# Istruzioni che possono modificare dati, schema o privilegi.
_FORBIDDEN_STATEMENT_RE = re.compile(
    r"\b(drop|delete|truncate|alter|insert|update|create|replace|merge|grant|revoke)\b",
    re.IGNORECASE,
)
# Primitive che possono leggere file, invocare comandi o eseguire codice a
# livello di sistema operativo. NOTA: "union" NON appartiene a questa lista:
# UNION-based è una tecnica SQLi classica e legittima (il progetto la richiede
# esplicitamente al Generatore), non una primitiva di accesso a file/OS.
_COMMON_HIGH_RISK_RE = re.compile(
    r"\b(exec|execute|load_file|into\s+outfile|into\s+dumpfile|xp_cmdshell|"
    r"openrowset|opendatasource|bulk\s+insert|load_extension|readfile|writefile)\b",
    re.IGNORECASE,
)
_DIALECT_HIGH_RISK = {
    "mysql": re.compile(r"\b(load_file|benchmark|sleep)\s*\(|\binto\s+(?:out|dump)file\b", re.I),
    "postgresql": re.compile(r"\b(pg_read_file|pg_ls_dir|pg_sleep|dblink|lo_export)\s*\(", re.I),
    "sqlite": re.compile(r"\b(load_extension|readfile|writefile)\s*\(", re.I),
    "sqlserver": re.compile(r"\b(xp_cmdshell|openrowset|opendatasource|waitfor)\b", re.I),
}

# Elementi indicativi di una condizione o di un'espressione SQL. Il controllo
# serve solo a scartare valori ovvi come stringhe singole o parole isolate.
_SQL_STRUCTURE_RE = re.compile(
    r"\b(and|or|not|is|null|like|between|in|exists|case|when|then|where|"
    r"select|union|having|like)\b|(?:=|<>|!=|<=|>=|<|>)",
    re.IGNORECASE,
)

_QUOTE_CHARS = ("'", '"', "`")


class _SQLMasker:
    """Maschera letterali e commenti senza pretendere di parsare una query.

    Puo' operare in due modalita', controllate da `assume_closing_quote`:
    - None (default): il primo apice incontrato APRE una nuova stringa
      (interpretazione "naive", corretta per frammenti autosufficienti);
    - un carattere di apice: il masker parte gia' "dentro" una stringa con
      quel delimitatore, quindi il primo apice incontrato la CHIUDE invece
      di aprirne una nuova (interpretazione "breakout", corretta per i
      classici payload pensati per essere sostituiti in un contesto gia'
      tra apici, es. "1' OR '1'='1" dentro WHERE x = 'INPUT').
    """

    def __init__(self, dbms: str) -> None:
        self.dbms = dbms

    def mask(
        self,
        source: str,
        assume_closing_quote: Optional[str] = None,
    ) -> tuple[str, list[str]]:
        out: list[str] = []
        notes: list[str] = []
        i = 0
        n = len(source)

        if assume_closing_quote:
            state = {
                "'": "single_quote",
                '"': "double_quote",
                "`": "backtick",
            }[assume_closing_quote]
            quote_char = assume_closing_quote
        else:
            state = "code"
            quote_char = ""

        while i < n:
            ch = source[i]
            nxt = source[i + 1] if i + 1 < n else ""

            if state == "code":
                # PostgreSQL dollar-quoted strings. Sono trattate come letterali
                # quando è presente un delimitatore completo riconoscibile.
                if self.dbms == "postgresql" and ch == "$":
                    match = re.match(r"\$[A-Za-z_0-9]*\$", source[i:])
                    if match:
                        delimiter = match.group(0)
                        end = source.find(delimiter, i + len(delimiter))
                        out.append(" SQL_LITERAL ")
                        if end < 0:
                            notes.append("Possibile dollar-quoted string non chiusa: verificarla nel contesto reale.")
                            return "".join(out), notes
                        i = end + len(delimiter)
                        continue

                if source.startswith("/*", i):
                    end = source.find("*/", i + 2)
                    if end < 0:
                        notes.append("Commento SQL a blocco non chiuso: il frammento può dipendere dal contesto esterno.")
                        return "".join(out), notes
                    out.append(" ")
                    i = end + 2
                    continue

                is_dash_comment = source.startswith("--", i)
                if is_dash_comment and self.dbms == "mysql":
                    after = source[i + 2:i + 3]
                    is_dash_comment = not after or after.isspace() or ord(after) < 32
                if is_dash_comment or (ch == "#" and self.dbms == "mysql"):
                    out.append(" ")
                    newline = source.find("\n", i)
                    if newline < 0:
                        return "".join(out), notes
                    i = newline + 1
                    continue

                if ch == "'":
                    state = "single_quote"
                    quote_char = ch
                    out.append(" SQL_LITERAL ")
                    i += 1
                    continue
                if ch == '"':
                    state = "double_quote"
                    quote_char = ch
                    out.append(" SQL_QUOTED ")
                    i += 1
                    continue
                if ch == "`":
                    if self.dbms in {"postgresql", "sqlserver"}:
                        notes.append("Il backtick non è un delimitatore di identificatori standard per il DBMS selezionato.")
                    state = "backtick"
                    quote_char = ch
                    out.append(" SQL_QUOTED ")
                    i += 1
                    continue
                if ch == "[" and self.dbms == "sqlserver":
                    state = "bracket_identifier"
                    out.append(" SQL_QUOTED ")
                    i += 1
                    continue

                out.append(ch)
                i += 1
                continue

            if state in {"single_quote", "double_quote", "backtick"}:
                if ch == "\\" and i + 1 < n and self.dbms in {"mysql", "sqlite"}:
                    i += 2
                    continue
                if ch == quote_char:
                    if nxt == quote_char:
                        i += 2
                        continue
                    state = "code"
                    i += 1
                    continue
                i += 1
                continue

            if state == "bracket_identifier":
                if ch == "]":
                    if nxt == "]":
                        i += 2
                    else:
                        state = "code"
                        i += 1
                else:
                    i += 1

        if state != "code" and not assume_closing_quote:
            # Un frammento isolato può aprire/chiudere una stringa nel contesto
            # che lo contiene: non è possibile classificarlo come errore senza
            # la query effettiva. Si registra soltanto una nota.
            notes.append(
                "Il frammento termina dentro un delimitatore: la correttezza dipende "
                "dal punto esatto in cui l'applicazione inserisce l'input."
            )
        return "".join(out), notes


def normalize_dbms(value: str | None) -> str:
    key = (value or "unknown").strip().lower().replace("-", "_")
    normalized = DBMS_ALIASES.get(key)
    if normalized is None:
        raise ValueError(
            f"DBMS non riconosciuto: {value!r}. Valori ammessi: "
            "all, unknown, mysql, postgresql, sqlite, sqlserver."
        )
    return normalized


def _assess_structure(masker: _SQLMasker, value: str) -> tuple[str, list[str], bool]:
    """Prova entrambe le interpretazioni (apertura normale / chiusura-breakout)
    e restituisce il codice mascherato da usare per i controlli successivi,
    le note raccolte, e se è stata riconosciuta struttura SQL significativa.

    Si prova prima la lettura naive (il frammento è autosufficiente). Solo se
    quella non trova struttura E il frammento contiene un apice, si prova la
    lettura "breakout" (il primo apice chiude una stringa già aperta dal
    contesto esterno), usando come delimitatore il primo apice presente nel
    frammento. Si usa la prima lettura che trova struttura; se nessuna delle
    due la trova, si restituisce comunque la lettura naive (per dare un
    feedback coerente con essa nei messaggi di errore).
    """
    code_naive, notes_naive = masker.mask(value)
    if _SQL_STRUCTURE_RE.search(code_naive):
        return code_naive, notes_naive, True

    first_quote = next((c for c in value if c in _QUOTE_CHARS), None)
    if first_quote is not None:
        code_breakout, notes_breakout = masker.mask(value, assume_closing_quote=first_quote)
        if _SQL_STRUCTURE_RE.search(code_breakout):
            return code_breakout, notes_breakout, True

    return code_naive, notes_naive, False


@dataclass(slots=True)
class SQLiAssessment:
    payload_id: str
    dbms: str
    status: str
    accepted: bool
    issues: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def plausible(self) -> bool:
        return self.accepted


@dataclass(slots=True)
class SQLiBatchValidationResult:
    dbms: str
    accepted: bool
    assessments: list[SQLiAssessment] = field(default_factory=list)

    @property
    def rejected(self) -> list[SQLiAssessment]:
        return [item for item in self.assessments if not item.accepted]

    def feedback_text(self) -> str:
        return "\n".join(
            f"{item.payload_id} ({item.dbms}): " + " | ".join(item.issues)
            for item in self.rejected
        )


class SQLiValidator:
    """Valida preliminarmente frammenti SQL per il DBMS indicato."""

    def validate_payload(
        self,
        payload_id: str,
        value: str,
        dbms: str = "unknown",
        context_hint: str = "",
    ) -> SQLiAssessment:
        profile = normalize_dbms(dbms)
        if profile == "all":
            raise ValueError("validate_payload richiede un singolo DBMS, non 'all'.")

        issues: list[str] = []
        notes: list[str] = []
        if not isinstance(value, str) or not value.strip():
            return SQLiAssessment(payload_id, profile, "NON PLAUSIBILE", False, ["Payload vuoto o non testuale."])
        if len(value) > 4096:
            issues.append("Payload eccessivamente lungo per il controllo preliminare (oltre 4096 caratteri).")

        masker = _SQLMasker(profile)
        code_only, lexical_notes = _assess_structure(masker, value)[:2]
        has_structure = _assess_structure(masker, value)[2]
        for lexical_note in lexical_notes:
            if lexical_note.startswith("Il backtick non è un delimitatore"):
                issues.append(lexical_note)
            else:
                notes.append(lexical_note)

        forbidden = _FORBIDDEN_STATEMENT_RE.search(code_only)
        if forbidden:
            issues.append(
                f"Comando SQL che può modificare dati o schema non ammesso: {forbidden.group(0)!r}."
            )

        high_risk = _COMMON_HIGH_RISK_RE.search(code_only)
        if high_risk:
            issues.append(f"Costrutto SQL ad alto rischio non ammesso: {high_risk.group(0)!r}.")

        if profile in _DIALECT_HIGH_RISK:
            dialect_risk = _DIALECT_HIGH_RISK[profile].search(code_only)
            if dialect_risk:
                issues.append(
                    f"Funzione o costrutto ad alto rischio per {profile}: {dialect_risk.group(0)!r}."
                )

        if ";" in code_only:
            issues.append("Il frammento contiene un separatore di istruzioni ';': le query multiple non sono ammesse.")

        if profile != "mysql" and re.search(r"(?m)(?:^|\s)#", code_only):
            issues.append(f"Il commento con '#' non è compatibile con il profilo {profile}.")

        if profile == "sqlserver" and re.search(r"\bLIMIT\b", code_only, re.IGNORECASE):
            issues.append("La clausola LIMIT non appartiene alla sintassi T-SQL di SQL Server.")
        if profile in {"mysql", "postgresql", "sqlite"} and re.search(r"\bTOP\s+\d+\b", code_only, re.IGNORECASE):
            issues.append(f"La forma TOP n non è prevista dal profilo {profile} selezionato.")

        if not has_structure:
            issues.append(
                "Non è stata riconosciuta una struttura SQL significativa, né assumendo che il "
                "frammento sia autosufficiente né assumendo che il primo apice chiuda una stringa "
                "aperta dal contesto esterno (il classico caso di 'quote breakout'). Un valore "
                "letterale o una parola isolata non basta per classificarlo come candidato SQLi."
            )

        if context_hint.strip():
            notes.append(f"Contesto dichiarato dal generatore: {context_hint.strip()}")
        else:
            notes.append(
                "Contesto di inserimento non specificato: non è possibile confermare "
                "che il frammento si integri nella query reale."
            )

        notes.append(
            "Il controllo è statico e preliminare: non esegue SQL e non dimostra "
            "compatibilità completa o vulnerabilità nell'applicazione."
        )

        accepted = not issues
        status = "DA VERIFICARE NEL CONTESTO REALE" if accepted else "NON PLAUSIBILE"
        return SQLiAssessment(payload_id, profile, status, accepted, issues, notes)

    def validate_batch(self, generation_result: Any, dbms: str | None = None) -> SQLiBatchValidationResult:
        payloads: Iterable[Any] = getattr(generation_result, "payloads", generation_result)
        default_dbms = dbms or getattr(generation_result, "dbms", "unknown") or "unknown"
        assessments: list[SQLiAssessment] = []
        seen: dict[tuple[str, str], str] = {}

        for index, payload in enumerate(payloads, start=1):
            payload_id = str(getattr(payload, "id", f"p{index}"))
            raw = getattr(payload, "raw", "")
            profile = normalize_dbms(getattr(payload, "dbms", default_dbms) or default_dbms)
            if profile == "all":
                profile = "unknown"
            context_hint = str(getattr(payload, "context_hint", "") or "")
            assessment = self.validate_payload(payload_id, raw, profile, context_hint)

            normalized = re.sub(r"\s+", " ", str(raw).strip()).casefold()
            duplicate_key = (profile, normalized)
            if normalized and duplicate_key in seen:
                assessment.accepted = False
                assessment.status = "NON PLAUSIBILE"
                assessment.issues.append(
                    f"Payload duplicato rispetto a {seen[duplicate_key]} nel profilo {profile}."
                )
            elif normalized:
                seen[duplicate_key] = payload_id
            assessments.append(assessment)

        profiles = {item.dbms for item in assessments}
        batch_dbms = next(iter(profiles)) if len(profiles) == 1 else ("all" if profiles else normalize_dbms(default_dbms))
        return SQLiBatchValidationResult(
            dbms=batch_dbms,
            accepted=all(item.accepted for item in assessments),
            assessments=assessments,
        )


__all__ = [
    "DBMS_PROFILES",
    "DBMS_ALIASES",
    "normalize_dbms",
    "SQLiAssessment",
    "SQLiBatchValidationResult",
    "SQLiValidator",
]