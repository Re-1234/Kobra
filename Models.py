"""Modelli dati condivisi tra gli agenti."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Optional


@dataclass
class PayloadCandidate:
    """Un singolo payload prodotto dall'Agente Generatore."""
    id: str
    raw: str
    technique_hint: str = ""


@dataclass
class GenerationResult:
    """Output completo dell'Agente Generatore."""
    vuln_type: str
    context: str
    payloads: list[PayloadCandidate] = field(default_factory=list)
    model: str = ""
    temperature: float = 0.0
    raw_model_output: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ObfuscatedPayload:
    """Variante collegata all'originale e accompagnata da verifiche."""
    original_id: str
    obfuscated: str
    technique: str = ""
    technique_plausibile: Optional[bool] = None
    techniques_requested: list[str] = field(default_factory=list)
    techniques_detected: list[str] = field(default_factory=list)
    techniques_failed: list[str] = field(default_factory=list)


@dataclass
class ObfuscationResult:
    """Output completo dell'Agente Offuscatore, inclusi gli ID non riusciti."""
    vuln_type: str
    items: list[ObfuscatedPayload] = field(default_factory=list)
    model: str = ""
    temperature: float = 0.0
    raw_model_output: str = ""
    skipped_payloads: list[str] = field(default_factory=list)
    failure_reasons: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)
