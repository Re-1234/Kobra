"""Genera casi diagnostici SQL parametrizzati per test difensivi in laboratorio.

I test verificano che valori ordinari siano passati come parametri e trattati
come dati letterali. Non generano stringhe per aggirare autenticazione,
modificare record o leggere dati non autorizzati.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from Generatore.sql_validator import normalize_dbms


@dataclass(frozen=True)
class SQLDiagnosticCase:
    dbms: str
    name: str
    sql: str
    parameters: dict[str, str]
    expected_behavior: str
    purpose: str
    assumptions: tuple[str, ...]


def _placeholder(profile: str) -> str:
    return {
        "mysql": "?",
        "postgresql": "$1",
        "sqlite": "?1",
        "sqlserver": "@username",
    }[profile]


def build_auth_input_test_cases(analysis: Any, dbms: str) -> list[SQLDiagnosticCase]:
    """Costruisce test innocui per la gestione letterale dei campi di login.

    La query usa esclusivamente bind parameters. Il valore con apostrofo
    (O'Connor) è un dato di prova comune, non una sintassi SQL da eseguire.
    """
    profile = normalize_dbms(dbms)
    if profile not in {"mysql", "postgresql", "sqlite", "sqlserver"}:
        raise ValueError(f"Profilo DBMS non supportato: {dbms!r}")

    field_names = {getattr(item, "name", "") for item in getattr(analysis, "fields", ())}
    if not {"username", "password"}.issubset(field_names):
        raise ValueError("Il contesto deve identificare username e password.")

    marker = _placeholder(profile)
    assumptions = (
        "Schema illustrativo: tabella users con colonne user_id e username.",
        "La query non confronta la password in chiaro; il backend verifica la password rispetto all'hash memorizzato.",
        "Usare esclusivamente un database e account di test isolati.",
    )

    return [
        SQLDiagnosticCase(
            dbms=profile,
            name="username_apostrophe_literal",
            sql=(
                "SELECT user_id FROM users "
                f"WHERE username = {marker}"
            ),
            parameters={"username": "O'Connor"},
            expected_behavior=(
                "Il valore O'Connor deve essere trattato come un singolo valore letterale; "
                "non deve cambiare la struttura della query."
            ),
            purpose="Verificare il binding di un username contenente un apostrofo legittimo.",
            assumptions=assumptions,
        ),
        SQLDiagnosticCase(
            dbms=profile,
            name="username_email_literal",
            sql=(
                "SELECT COUNT(*) AS matching_users FROM users "
                f"WHERE username = {marker}"
            ),
            parameters={"username": "kobra.test+login@example.invalid"},
            expected_behavior=(
                "La stringa deve essere confrontata come dato letterale e restituire "
                "un conteggio coerente con i soli dati sintetici predisposti nel fixture."
            ),
            purpose="Verificare caratteri come punto, più e chiocciola in un parametro.",
            assumptions=assumptions,
        ),
        SQLDiagnosticCase(
            dbms=profile,
            name="username_unicode_literal",
            sql=(
                "SELECT user_id FROM users "
                f"WHERE username = {marker}"
            ),
            parameters={"username": "utente-di-test-è"},
            expected_behavior=(
                "Il valore Unicode deve essere gestito secondo la codifica del driver "
                "e confrontato come dato, senza alterare la query."
            ),
            purpose="Verificare la gestione di caratteri Unicode nell'username.",
            assumptions=assumptions,
        ),
    ]
