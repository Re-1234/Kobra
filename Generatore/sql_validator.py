"""Validazione statica preliminare di candidati SQLi per più dialetti.

Il validatore non esegue query e non dimostra una vulnerabilità nell'applicazione.
Richiede la query di laboratorio con un singolo segnaposto __KOBRA_INPUT__.
Il frammento raw viene sostituito nel template e la query completa viene analizzata
nel dialetto selezionato. In questo modo è possibile distinguere una semplice
stringa/valore da un input che modifica la struttura sintattica della query.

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
_SQLGLOT_DIALECTS = {
    "mysql": "mysql",
    "postgresql": "postgres",
    "sqlite": "sqlite",
    "sqlserver": "tsql",
}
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


def _ast_shape(node: Any) -> Any:
    """Forma l'AST ignorando i valori letterali ma conservando operatori e identificatori."""
    if hasattr(node, "key") and hasattr(node, "args") and isinstance(node.args, dict):
        key = str(node.key)
        normalized_args = []
        for name, value in node.args.items():
            if name in {"comments", "line", "col", "start", "end"}:
                continue
            if key == "literal" and name == "this":
                continue
            normalized_args.append((name, _ast_shape(value)))
        return (key, tuple(normalized_args))
    if isinstance(node, (list, tuple)):
        return tuple(_ast_shape(item) for item in node)
    if isinstance(node, dict):
        return tuple(sorted((str(key), _ast_shape(value)) for key, value in node.items()))
    return node


class SQLiValidator:
    """Valida frammenti SQL nel contesto della query che li incorpora.

    La regex lessicale serve soltanto per controlli preliminari di policy.
    La verifica sintattica viene eseguita sulla query completa ottenuta
    sostituendo SQL_INPUT_PLACEHOLDER nel template fornito dall'utente.
    """

    @staticmethod
    def _parse_in_context(
        query_template: str,
        value: str,
        profile: str,
    ) -> list[str]:
        """Controlla che la query risultante sia analizzabile nel dialetto scelto.

        SQLGlot è un parser statico e deliberatamente permissivo: un parse
        riuscito non prova che il DBMS reale accetti la query o che esista lo
        schema referenziato. Qui viene usato come filtro di sintassi, non come
        sostituto del motore DBMS.
        """
        issues: list[str] = []
        if query_template.count(SQL_INPUT_PLACEHOLDER) != 1:
            return [
                "Contesto SQL mancante o ambiguo: fornire una query di laboratorio "
                f"con un solo segnaposto {SQL_INPUT_PLACEHOLDER!r} nel punto di inserimento."
            ]

        dialect = _SQLGLOT_DIALECTS.get(profile)
        if not dialect:
            return [
                f"Dialetto SQL non determinabile per il profilo {profile!r}: "
                "specificare uno dei quattro DBMS supportati."
            ]

        full_query = query_template.replace(SQL_INPUT_PLACEHOLDER, value)
        baseline_query = query_template.replace(SQL_INPUT_PLACEHOLDER, "1")

        try:
            from sqlglot import parse
            from sqlglot.errors import ErrorLevel
        except ImportError:
            return [
                "Parser SQLGlot non installato: eseguire 'pip install sqlglot' "
                "per abilitare il controllo sintattico nel contesto completo."
            ]

        try:
            baseline = parse(
                baseline_query,
                read=dialect,
                error_level=ErrorLevel.RAISE,
            )
            if len(baseline) != 1 or baseline[0] is None:
                return [
                    "La query modello con il segnaposto sostituito da un valore neutro "
                    "non forma una singola istruzione SQL analizzabile. Correggere il template."
                ]

            parsed = parse(
                full_query,
                read=dialect,
                error_level=ErrorLevel.RAISE,
            )
            if len(parsed) != 1 or parsed[0] is None:
                issues.append(
                    "La query completa ottenuta sostituendo l'input non forma "
                    "esattamente una singola istruzione SQL."
                )
            elif getattr(parsed[0], "key", "") not in {"select", "union"}:
                issues.append(
                    "La query risultante non è una query SELECT. Per questi test "
                    "sono ammesse soltanto verifiche in sola lettura."
                )
            elif _ast_shape(baseline[0]) == _ast_shape(parsed[0]):
                issues.append(
                    "L'input rimane un semplice valore letterale nella query: "
                    "non modifica la struttura SQL nel punto di inserimento e "
                    "non costituisce un candidato SQLi strutturalmente significativo."
                )
        except Exception as exc:
            # Non si espone una stack trace del parser nel report, ma si mantiene
            # un dettaglio utile per il ciclo di riparazione.
            detail = str(exc).splitlines()[0][:240] or exc.__class__.__name__
            issues.append(
                f"Sintassi non analizzabile nel dialetto {profile}: {detail}"
            )

        return issues

    def validate_payload(
        self,
        payload_id: str,
        value: str,
        dbms: str = "unknown",
        context_hint: str = "",
        query_template: str = "",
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

        code_only, lexical_notes = _SQLMasker(profile).mask(value)
        if re.search(r"\bNULL\s*\(\s*\)", code_only, re.IGNORECASE):
            issues.append(
                "NULL è un letterale SQL, non una funzione: la forma NULL() non è valida."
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
        if re.search(r"--|/\*|\*/|#", value):
            issues.append(
                "I commenti SQL non sono ammessi nei candidati di questo profilo di test: "
                "non usare --, # o /* */."
            )

        if profile != "mysql" and re.search(r"(?m)(?:^|\s)#", code_only):
            issues.append(f"Il commento con '#' non è compatibile con il profilo {profile}.")

        if profile == "sqlserver" and re.search(r"\bLIMIT\b", code_only, re.IGNORECASE):
            issues.append("La clausola LIMIT non appartiene alla sintassi T-SQL di SQL Server.")
        if profile in {"mysql", "postgresql", "sqlite"} and re.search(r"\bTOP\s+\d+\b", code_only, re.IGNORECASE):
            issues.append(f"La forma TOP n non è prevista dal profilo {profile} selezionato.")

        if not _SQL_STRUCTURE_RE.search(code_only):
            issues.append(
                "Non è stata riconosciuta una struttura SQL significativa fuori da stringhe e commenti. "
                "Un valore letterale o una parola isolata non basta per classificarlo come candidato SQLi."
            )

        if query_template.strip():
            syntax_issues = self._parse_in_context(query_template, value, profile)
            issues.extend(syntax_issues)
            if not syntax_issues:
                notes.append(
                    "La query completa è stata analizzata staticamente con SQLGlot "
                    f"usando il dialetto {profile}. Il parsing non verifica schema, "
                    "funzioni disponibili o comportamento del DBMS reale."
                )
        else:
            issues.append(
                "Query di contesto non fornita: non è possibile stabilire se il frammento "
                "sia sintatticamente valido nel punto di inserimento. Fornire una query "
                f"con un solo segnaposto {SQL_INPUT_PLACEHOLDER}."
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
        query_template = str(getattr(generation_result, "context", "") or "")
        assessments: list[SQLiAssessment] = []
        seen: dict[tuple[str, str], str] = {}

        for index, payload in enumerate(payloads, start=1):
            payload_id = str(getattr(payload, "id", f"p{index}"))
            raw = getattr(payload, "raw", "")
            profile = normalize_dbms(getattr(payload, "dbms", default_dbms) or default_dbms)
            if profile == "all":
                profile = "unknown"
            context_hint = str(getattr(payload, "context_hint", "") or "")
            assessment = self.validate_payload(
                payload_id,
                raw,
                profile,
                context_hint,
                query_template=query_template,
            )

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
    "SQL_INPUT_PLACEHOLDER",
    "normalize_dbms",
    "SQLiAssessment",
    "SQLiBatchValidationResult",
    "SQLiValidator",
]
