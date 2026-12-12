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
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable

DBMS_PROFILES: tuple[str, ...] = ("mysql", "postgresql", "sqlite", "sqlserver")
SQL_INPUT_PLACEHOLDER = "__KOBRA_INPUT__"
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
# Primitive che possono leggere file, invocare comandi o provocare carichi
# intenzionalmente elevati. Il controllo viene eseguito sul codice SQL
# esterno a stringhe e commenti, non sul testo letterale.
_COMMON_HIGH_RISK_RE = re.compile(
    r"\b(exec|execute|load_file|into\s+outfile|into\s+dumpfile|xp_cmdshell|"
    r"openrowset|opendatasource|bulk\s+insert|load_extension|readfile|writefile|union)\b",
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

# Il controllo strutturale non è un parser SQL: evita però di accettare
# frammenti palesemente incompleti come "AND", "=" o "AND 1 =".
_SQL_ATOM = r"(?:\d+(?:\.\d+)?|[A-Za-z_][A-Za-z_0-9$]*(?:\.[A-Za-z_][A-Za-z_0-9$]*)*|'(?:''|[^'])*'?|\"(?:\"\"|[^\"])*\"?)"
_COMPLETE_COMPARISON_RE = re.compile(
    rf"(?P<left>{_SQL_ATOM})\s*(?:=|<>|!=|<=|>=|<|>|\bLIKE\b)\s*(?P<right>{_SQL_ATOM})",
    re.IGNORECASE,
)


def _has_complete_comparison(raw: str, code_only: str) -> bool:
    """Richiede operatore SQL esterno alle stringhe e due operandi riconoscibili."""
    has_operator_outside_literal = bool(re.search(r"(?:=|<>|!=|<=|>=|<|>)|\bLIKE\b", code_only, re.I))
    return has_operator_outside_literal and bool(_COMPLETE_COMPARISON_RE.search(raw))


class _SQLMasker:
    """Maschera letterali e commenti senza pretendere di parsare una query."""

    def __init__(self, dbms: str) -> None:
        self.dbms = dbms

    def mask(self, source: str) -> tuple[str, list[str]]:
        out: list[str] = []
        notes: list[str] = []
        i = 0
        n = len(source)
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

        if state != "code":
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
        allow_obfuscation_comments: bool = False,
    ) -> SQLiAssessment:
        """Valida un frammento SQLi.

        allow_obfuscation_comments: in GENERAZIONE resta False e i commenti SQL
        (--, /* */, #) vengono rifiutati, perché un payload di base non deve
        contenerli. In OFFUSCAMENTO l'Agente Offuscatore lo imposta a True,
        perché il commento inline /**/ è una tecnica di elusione legittima che
        si vuole proprio testare: il masker lo neutralizza comunque a spazio
        prima dei controlli strutturali, quindi la struttura resta verificata.
        """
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
        code_only, lexical_notes = masker.mask(value)
        # Un frammento che inizia con un apice può chiudere una stringa già
        # aperta dalla query applicativa. In assenza della query reale valutiamo
        # anche questa interpretazione, senza dichiararla prova di compatibilità.
        if not _SQL_STRUCTURE_RE.search(code_only) and value.lstrip().startswith(("'", '"')):
            stripped = value.lstrip()
            breakout_code, breakout_notes = masker.mask(stripped[1:])
            if _SQL_STRUCTURE_RE.search(breakout_code):
                code_only = breakout_code
                lexical_notes.extend(breakout_notes)
                notes.append(
                    "Struttura riconosciuta assumendo che il primo apice chiuda una stringa "
                    "aperta dalla query esterna; ipotesi da verificare nel laboratorio."
                )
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

        if re.search(r"\bSELECT\b", code_only, re.IGNORECASE):
            issues.append(
                "L'elemento raw deve essere un frammento di input per il laboratorio, "
                "non una query SELECT autonoma o un template applicativo."
            )

        high_risk = _COMMON_HIGH_RISK_RE.search(code_only)
        if high_risk:
            issues.append(f"Costrutto SQL ad alto rischio non ammesso: {high_risk.group(0)!r}.")

        if re.search(r"\bOR\b", code_only, re.IGNORECASE):
            issues.append(
                "Gli OR non sono ammessi in questa suite di test login: usare condizioni AND "
                "di confronto per evitare prove che possano trasformarsi in bypass dell'autenticazione."
            )
        # I commenti SQL sono vietati nei payload DI BASE (generazione), ma sono
        # una tecnica di offuscamento legittima: quando si valida una variante
        # offuscata (allow_obfuscation_comments=True) non vanno rifiutati. Il
        # masker li ha comunque già neutralizzati a spazio per i controlli di
        # struttura qui sopra, quindi la condizione SQL resta verificata.
        if not allow_obfuscation_comments and re.search(r"--|/\*|\*/|#", value):
            issues.append("I commenti SQL non sono ammessi nei test login di questa suite.")

        if profile in _DIALECT_HIGH_RISK:
            dialect_risk = _DIALECT_HIGH_RISK[profile].search(code_only)
            if dialect_risk:
                issues.append(
                    f"Funzione o costrutto ad alto rischio per {profile}: {dialect_risk.group(0)!r}."
                )

        if ";" in code_only:
            issues.append("Il frammento contiene un separatore di istruzioni ';': le query multiple non sono ammesse.")

        if not allow_obfuscation_comments and profile != "mysql" and re.search(r"(?m)(?:^|\s)#", code_only):
            issues.append(f"Il commento con '#' non è compatibile con il profilo {profile}.")

        if profile == "sqlserver" and re.search(r"\bLIMIT\b", code_only, re.IGNORECASE):
            issues.append("La clausola LIMIT non appartiene alla sintassi T-SQL di SQL Server.")
        if profile in {"mysql", "postgresql", "sqlite"} and re.search(r"\bTOP\s+\d+\b", code_only, re.IGNORECASE):
            issues.append(f"La forma TOP n non è prevista dal profilo {profile} selezionato.")

        if not _SQL_STRUCTURE_RE.search(code_only) or not _has_complete_comparison(value, code_only):
            issues.append(
                "Non è stata riconosciuta una condizione SQL completa: serve un operatore di confronto "
                "fuori dai letterali e due operandi riconoscibili. Parole isolate, AND senza condizione "
                "e confronti incompleti non vengono accettati."
            )

        if context_hint.strip():
            notes.append(f"Contesto dichiarato dal generatore: {context_hint.strip()}")
        else:
            notes.append(
                "Contesto di inserimento non specificato: non è possibile confermare "
                "che il frammento si integri nella query reale."
            )

        notes.append(
            "Il controllo è statico e preliminare: non esegue SQL, non fa parsing della query "
            "applicativa e non dimostra compatibilità o vulnerabilità. Il context_hint è un'ipotesi."
        )

        accepted = not issues
        status = "CONTROLLO STATICO SUPERATO - CONTESTO DA VERIFICARE" if accepted else "NON PLAUSIBILE"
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
    "SQL_INPUT_PLACEHOLDER",
    "DBMS_ALIASES",
    "normalize_dbms",
    "SQLiAssessment",
    "SQLiBatchValidationResult",
    "SQLiValidator",
]