"""Analisi euristica di descrizioni applicative per test difensivi di input.

Il modulo estrae soltanto informazioni esplicitamente presenti nella descrizione.
Non deduce query, tabelle, colonne, schema o vulnerabilità.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import re
from typing import Any


@dataclass(frozen=True)
class InputField:
    name: str
    data_type: str
    confidence: str


@dataclass(frozen=True)
class ContextAnalysis:
    application_type: str
    operation: str
    fields: tuple[InputField, ...]
    database_context: str
    query_structure: str
    confidence: str
    facts: tuple[str, ...]
    assumptions: tuple[str, ...]
    missing_information: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["fields"] = [asdict(item) for item in self.fields]
        return data

    def to_prompt_text(self) -> str:
        lines = [
            f"Tipo applicazione: {self.application_type}",
            f"Operazione: {self.operation}",
            f"Campi riconosciuti: {', '.join(f'{f.name} ({f.data_type})' for f in self.fields) or 'nessuno identificato'}",
            f"Contesto database: {self.database_context}",
            f"Struttura query: {self.query_structure}",
            f"Confidenza analisi: {self.confidence}",
            "Fatti esplicitamente menzionati:",
            *[f"- {item}" for item in self.facts],
            "Ipotesi da non trattare come fatti:",
            *[f"- {item}" for item in self.assumptions],
            "Informazioni mancanti:",
            *[f"- {item}" for item in self.missing_information],
        ]
        return "\n".join(lines)


def analyze_application_context(description: str) -> ContextAnalysis:
    """Classifica un contesto applicativo usando regole lessicali conservative."""
    text = (description or "").strip()
    folded = text.casefold()

    fields: list[InputField] = []
    facts: list[str] = []
    assumptions: list[str] = []
    missing: list[str] = []

    username_terms = (
        r"\busername\b", r"\buser\s*name\b", r"\buser\s*id\b",
        r"\bnome\s*utente\b", r"\bnome\s*dell[’']?utente\b",
        r"\bnome\s*user\b", r"\bidentificativo\s*(?:utente|user)\b",
        r"\baccount\s*(?:name|id)?\b", r"\butente\b",
    )
    password_terms = (r"\bpassword\b", r"\bpasswd\b", r"\bparola\s*d[’']ordine\b")
    email_terms = (r"\be-?mail\b", r"\bindirizzo\s*di\s*posta\b")

    def has_any(patterns: tuple[str, ...]) -> bool:
        return any(re.search(pattern, folded, re.IGNORECASE) for pattern in patterns)

    if has_any(username_terms):
        fields.append(InputField("username", "testo", "media"))
        facts.append("La descrizione menziona un identificativo/nome utente.")
    if has_any(password_terms):
        fields.append(InputField("password", "segreto testuale", "alta"))
        facts.append("La descrizione menziona una password.")
    if has_any(email_terms):
        fields.append(InputField("email", "indirizzo email", "media"))
        facts.append("La descrizione menziona un indirizzo email.")

    auth_terms = ("login", "autentic", "accedere", "accesso", "credenzial", "password")
    is_auth = any(term in folded for term in auth_terms) or (
        any(field.name == "username" for field in fields)
        and any(field.name == "password" for field in fields)
    )
    if is_auth:
        application_type = "form di autenticazione"
        operation = "autenticazione/login"
        assumptions.append(
            "I campi potrebbero essere verificati dal backend tramite un database; la descrizione non lo dimostra."
        )
    elif fields:
        application_type = "form con input utente"
        operation = "non determinata"
    else:
        application_type = "applicazione non classificata"
        operation = "non determinata"
        missing.append("Tipo di schermata/funzionalità e nomi dei campi di input.")

    if not text:
        missing.append("Descrizione del contesto applicativo.")
    if is_auth:
        missing.extend([
            "Query effettiva usata per verificare le credenziali.",
            "Uso di query parametrizzate/prepared statements.",
            "Comportamento atteso per credenziali valide e non valide di test.",
        ])
    else:
        missing.append("Query effettiva o modalità con cui l'applicazione usa gli input.")

    confidence = "media" if fields else "bassa"
    return ContextAnalysis(
        application_type=application_type,
        operation=operation,
        fields=tuple(fields),
        database_context="non specificato dalla descrizione",
        query_structure="sconosciuta; non inferita",
        confidence=confidence,
        facts=tuple(facts or (["Descrizione testuale fornita dall'utente."] if text else [])),
        assumptions=tuple(assumptions),
        missing_information=tuple(dict.fromkeys(missing)),
    )


def is_safe_input_test_value(value: str) -> bool:
    """Accetta dati di prova ordinari, non frammenti di sintassi SQL.

    Consente apostrofi interni (es. O'Connor) per verificare la gestione dei dati,
    ma rifiuta operatori, commenti, parentesi e parole SQL tipiche.
    """
    if not isinstance(value, str):
        return False
    candidate = value.strip()
    if not candidate or len(candidate) > 128:
        return False
    if candidate[0] in "'\"`" or candidate[-1] in "'\"`":
        return False
    if re.search(r"[=<>;()*/\\]|--|/\*|\*/|#", candidate):
        return False
    sql_words = {
        "and", "or", "union", "select", "insert", "update", "delete", "drop",
        "alter", "create", "where", "having", "exec", "execute", "grant", "revoke",
    }
    if any(token.casefold() in sql_words for token in re.findall(r"[A-Za-z_]+", candidate)):
        return False
    # Lettere, numeri e un sottoinsieme di punteggiatura normale per username/password.
    return all(ch.isalnum() or ch in " _-.@+!'$%" or ch == "_" for ch in candidate)
