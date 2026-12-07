"""Costruisce template SQL parametrizzati a partire dal ContextAnalyzer.

I template sono esempi difensivi di query, non payload SQLi. I nomi di tabella e
colonna sono ipotesi esplicite da adattare allo schema reale dell'applicazione.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from Generatore.sql_validator import normalize_dbms


@dataclass(frozen=True)
class SQLArtifact:
    dbms: str
    sql: str
    artifact_type: str
    parameter_mapping: tuple[str, ...]
    assumptions: tuple[str, ...]
    notes: tuple[str, ...]


def build_parameterized_auth_query(analysis: Any, dbms: str) -> SQLArtifact:
    """Produce una SELECT parametrizzata per recuperare l'hash dell'utente.

    La password NON viene concatenata o confrontata in SQL in chiaro: il
    backend deve verificare la password fornita contro password_hash usando
    una libreria di password hashing.
    """
    profile = normalize_dbms(dbms)
    if profile not in {"mysql", "postgresql", "sqlite", "sqlserver"}:
        raise ValueError(f"Profilo DBMS non supportato: {dbms!r}")

    fields = {getattr(item, "name", "") for item in getattr(analysis, "fields", ())}
    if not {"username", "password"}.issubset(fields):
        raise ValueError(
            "Il contesto non identifica chiaramente sia username sia password; "
            "non è possibile costruire un template di autenticazione attendibile."
        )

    placeholders = {
        "mysql": "?",
        "postgresql": "$1",
        "sqlite": "?1",
        "sqlserver": "@username",
    }
    marker = placeholders[profile]
    sql = (
        "SELECT user_id, password_hash\n"
        "FROM users\n"
        f"WHERE username = {marker};"
    )

    return SQLArtifact(
        dbms=profile,
        sql=sql,
        artifact_type="sql_statement",
        parameter_mapping=(f"username -> {marker}",),
        assumptions=(
            "Schema illustrativo: tabella users con colonne user_id, username e password_hash.",
            "La password viene verificata nell'applicazione contro password_hash; non viene confrontata in chiaro nella query.",
        ),
        notes=(
            "Template SQL parametrizzato: il valore di username deve essere passato come parametro separato.",
            "Il placeholder mostrato è indicativo; adattarlo al driver/libreria DB utilizzato.",
            "Non rappresenta una query estratta dall'applicazione né prova o esclude una SQL injection.",
        ),
    )
