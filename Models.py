"""Modelli dati condivisi tra gli agenti del progetto Kobra."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Optional


@dataclass
class PayloadCandidate:
    """Un candidato generato, eventualmente associato a un DBMS e a un contesto.

    artifact_type e metadata sono stati reintrodotti: GeneratorAgent._parse_output()
    e ObfuscatorAgent.obfuscate_each() li passano SEMPRE come argomento del
    costruttore (anche per XSS/command injection, non solo per gli "artefatti SQL"),
    quindi la loro assenza faceva fallire con TypeError qualsiasi generazione,
    non solo quella SQLi.
    """

    id: str
    raw: str
    technique_hint: str = ""
    dbms: str = "unknown"
    context_hint: str = ""
    # input_value = valore ordinario (default, usato da XSS/SQLi/command injection);
    # sql_statement = template applicativo; sqli_diagnostic_case = scenario di audit
    # backend, non è una query o un payload.
    artifact_type: str = "input_value"
    metadata: dict = field(default_factory=dict)


@dataclass
class GenerationResult:
    """Output completo del GeneratorAgent, anche aggregato su più DBMS."""

    vuln_type: str
    context: str
    payloads: list[PayloadCandidate] = field(default_factory=list)
    model: str = ""
    temperature: float = 0.0
    raw_model_output: str = ""
    dbms: str = "unknown"
    dbms_errors: dict[str, str] = field(default_factory=dict)
    # Errori di validazione/riparazione associati al singolo ID.
    # Gli elementi con errore non entrano in payloads e non raggiungono l'Offuscatore.
    candidate_errors: dict[str, str] = field(default_factory=dict)
    # Analisi strutturata del contesto applicativo (solo modalità descrittiva SQLi).
    context_analysis: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ObfuscatedPayload:
    """Variante trasformata collegata al candidato originale."""

    original_id: str
    obfuscated: str
    # Testo del payload originale (non offuscato), cosi' il report e i file
    # esportati possono mostrare/portare sempre entrambi, non solo la variante.
    original_raw: str = ""
    technique: str = ""
    technique_plausibile: Optional[bool] = None
    techniques_requested: list[str] = field(default_factory=list)
    techniques_detected: list[str] = field(default_factory=list)
    techniques_failed: list[str] = field(default_factory=list)
    transformation_source: str = "llm"
    dbms: str = "unknown"


@dataclass
class ObfuscationResult:
    """Output dell'Agente Offuscatore, inclusi payload saltati e motivazioni."""

    vuln_type: str
    items: list[ObfuscatedPayload] = field(default_factory=list)
    model: str = ""
    temperature: float = 0.0
    raw_model_output: str = ""
    skipped_payloads: list[str] = field(default_factory=list)
    failure_reasons: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)