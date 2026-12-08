"""Validazione statica preliminare di candidati SQLi per più dialetti.

Il validatore non esegue query e non dimostra una vulnerabilità nell'applicazione.
Supporta due modalità: query di laboratorio con un singolo segnaposto
__KOBRA_INPUT__ (controllo contestuale tramite parser) oppure descrizione testuale
del contesto (soli controlli euristici, senza fingere di conoscere la query reale).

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

from Generatore.Context_analyzer import is_safe_input_test_value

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

# Elementi indicativi di una condizione o di un'espressione SQL. Non basta
# una parola isolata (ad esempio NULL) per riconoscere una struttura.
_SQL_STRUCTURE_RE = re.compile(
    r"\b(and|or|not|is|like|between|in|exists|case|when|then|where|"
    r"select|union|having)\b|(?:=|<>|!=|<=|>=|<|>)",
    re.IGNORECASE,
)
_BOUNDARY_PROBE_RE = re.compile(r"""^[A-Za-z0-9 _.-]{0,80}['"\\)]$""")
_BOOLEAN_TAUTOLOGY_RE = re.compile(
    r"""\bor\s+(?:1\s*=\s*1|0\s*=\s*0|true\b|false\s*=\s*false|
    '([^']+)'\s*=\s*'\1'|"([^"]+)"\s*=\s*"\2")""",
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
    """Valida candidati SQLi in modalità query concreta o contesto descrittivo.

    La regex lessicale serve per controlli preliminari di policy. Se l'utente
    fornisce una query con un solo SQL_INPUT_PLACEHOLDER, viene analizzata la
    query completa con SQLGlot. Se fornisce soltanto una descrizione naturale,
    si applicano euristiche e il risultato resta esplicitamente da verificare.
    """

    @staticmethod
    def _parse_in_context(
        query_template: str,
        value: str,
        profile: str,
        *,
        require_structure_change: bool = True,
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
            elif require_structure_change and _ast_shape(baseline[0]) == _ast_shape(parsed[0]):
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

    @staticmethod
    def _validate_sql_artifact(value: str, profile: str) -> list[str]:
        """Controlli conservativi su una query parametrizzata completa in sola lettura."""
        issues: list[str] = []
        statement = value.strip()
        if statement.endswith(";"):
            statement = statement[:-1].rstrip()
        if ";" in statement:
            issues.append("È ammessa una sola istruzione SQL, senza query multiple.")
        if re.search(r"--|/\*|\*/|#", statement):
            issues.append("I commenti SQL non sono ammessi nei template generati.")
        if not re.match(r"(?is)^SELECT\b", statement):
            issues.append("Il template deve essere una singola query SELECT in sola lettura.")
        if not re.search(r"(?is)\bFROM\s+[A-Za-z_][A-Za-z0-9_]*", statement):
            issues.append("La query deve contenere una clausola FROM con un identificatore di tabella.")
        if not re.search(r"(?is)\bWHERE\b", statement):
            issues.append("La query deve contenere una clausola WHERE per il parametro di ricerca.")

        marker_patterns = {
            "mysql": r"\?",
            "postgresql": r"\$[1-9][0-9]*",
            "sqlite": r"\?[1-9][0-9]*|\?",
            "sqlserver": r"@[A-Za-z_][A-Za-z0-9_]*",
        }
        if not re.search(marker_patterns[profile], statement):
            issues.append(
                f"Manca un parametro bind compatibile con {profile}; "
                "non interpolare direttamente i valori nella stringa SQL."
            )

        forbidden = _FORBIDDEN_STATEMENT_RE.search(statement)
        if forbidden:
            issues.append(f"Istruzione non ammessa nel template: {forbidden.group(0)!r}.")
        high_risk = _COMMON_HIGH_RISK_RE.search(statement)
        if high_risk:
            issues.append(f"Costrutto ad alto rischio non ammesso: {high_risk.group(0)!r}.")

        if profile == "sqlserver" and re.search(r"\bLIMIT\b", statement, re.I):
            issues.append("LIMIT non è sintassi T-SQL.")
        if profile != "sqlserver" and re.search(r"\bTOP\s+\d+\b", statement, re.I):
            issues.append(f"TOP n non è previsto nel profilo {profile}.")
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

        context_kind = context_hint.strip().casefold()
        if context_kind.startswith(("sql-artifact:", "sql-test-case:")):
            artifact_issues = self._validate_sql_artifact(value, profile)
            is_test_case = context_kind.startswith("sql-test-case:")
            notes = ([
                "Query diagnostica parametrizzata per un test difensivo in ambiente isolato.",
                "I valori di prova devono essere passati separatamente tramite bind parameters.",
                "Il test verifica la gestione letterale dell'input; non tenta di aggirare l'autenticazione.",
            ] if is_test_case else [
                "Artefatto SQL completo parametrizzato: non è un input da inserire in un campo e non è un payload SQLi.",
                "La query usa un parametro bind; il valore deve essere passato separatamente tramite il driver.",
                "Schema illustrativo: verificare nomi di tabella/colonne e placeholder con lo schema e il driver reali.",
            ])
            return SQLiAssessment(
                payload_id, profile,
                ("CASO DI TEST SQL PARAMETRIZZATO" if is_test_case else "TEMPLATE SQL PARAMETRIZZATO")
                if not artifact_issues else "NON PLAUSIBILE",
                not artifact_issues, artifact_issues, notes,
            )

        query_text = (query_template or "").strip()
        placeholder_count = query_text.count(SQL_INPUT_PLACEHOLDER)
        has_query_template = placeholder_count == 1
        has_context_description = bool(query_text) and placeholder_count == 0
        safe_input_mode = context_hint.strip().casefold().startswith("safe-input:")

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

        # Modalità descrittiva: i candidati sono dati sintetici, non frammenti SQL.
        # I valori devono sembrare input ordinari e non contenere sintassi attiva.
        is_boundary_probe = bool(_BOUNDARY_PROBE_RE.fullmatch(value.strip()))
        has_sql_structure = bool(_SQL_STRUCTURE_RE.search(code_only))
        if safe_input_mode:
            if not is_safe_input_test_value(value):
                issues.append(
                    "Il valore non rispetta il profilo safe-input: usa un dato sintetico "
                    "ordinario, senza operatori, commenti, parentesi o clausole SQL."
                )
            else:
                notes.append(
                    "Dato sintetico di robustezza dell'input. Non è un payload SQLi e "
                    "non dimostra una vulnerabilità; serve a verificare che il campo "
                    "venga trattato come dato letterale."
                )
        elif not has_sql_structure:
            issues.append(
                "Non è stata riconosciuta una struttura SQL significativa. In modalità "
                "descrittiva usa il profilo safe-input per dati ordinari; per verifiche "
                "sintattiche serve una query di laboratorio concreta."
            )

        auth_context = bool(re.search(
            r"\b(login|log\s*in|autenticaz\w*|authentication|username|user\s*name|password)\b",
            query_text,
            re.IGNORECASE,
        ))
        if (has_context_description or auth_context) and _BOOLEAN_TAUTOLOGY_RE.search(value):
            issues.append(
                "Condizione booleana tautologica non ammessa per il contesto di autenticazione: "
                "il controllo non deve tentare di aggirare il login."
            )

        if safe_input_mode and has_query_template:
            syntax_issues = self._parse_in_context(
                query_text, value, profile, require_structure_change=False
            )
            issues.extend(syntax_issues)
            if not syntax_issues:
                notes.append(
                    "La query completa è stata analizzata staticamente con SQLGlot "
                    f"usando {profile}; il dato è rimasto un letterale nella query. "
                    "Questo verifica la compatibilità sintattica del dato, non prova "
                    "né esclude da solo una vulnerabilità applicativa."
                )
        elif safe_input_mode:
            notes.append(
                "Validazione descrittiva: la query reale non è stata fornita. Il controllo "
                "ha verificato soltanto che il dato sintetico non contenga sintassi SQL attiva."
            )
        elif has_query_template:
            syntax_issues = self._parse_in_context(query_text, value, profile)
            issues.extend(syntax_issues)
            if not syntax_issues:
                notes.append(
                    "La query completa è stata analizzata staticamente con SQLGlot "
                    f"usando il dialetto {profile}. Il parsing non verifica schema, "
                    "funzioni disponibili o comportamento del DBMS reale."
                )
        elif has_context_description:
            notes.append(
                "Modalità descrittiva: non è stata fornita la query reale. Il controllo è "
                "euristico e lessicale; non può stabilire se il valore modifichi la struttura "
                "SQL effettiva né confermare la compatibilità sintattica nel punto d'inserimento."
            )
            if is_boundary_probe:
                notes.append(
                    "Il valore è classificato come probe di delimitazione; questo esito "
                    "non dimostra una SQL injection."
                )
        elif query_text and placeholder_count > 1:
            issues.append(
                f"La query SQL opzionale contiene più di un segnaposto {SQL_INPUT_PLACEHOLDER}; "
                "deve contenerne esattamente uno."
            )
        else:
            issues.append(
                "Contesto SQL mancante: descrivere l'applicazione e i campi di input oppure "
                "fornire una query con un solo segnaposto "
                f"{SQL_INPUT_PLACEHOLDER}."
            )

        if context_hint.strip():
            notes.append(f"Ipotesi sul campo/contesto formulate dal generatore: {context_hint.strip()}")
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
