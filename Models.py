"""Modelli dati condivisi tra gli agenti del progetto Kobra.

Questa versione mantiene compatibilita' con l'ObfuscatorAgent che produce
anche la lista dei payload saltati e le motivazioni dei fallimenti.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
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
    """Variante offuscata collegata al payload originale."""

    original_id: str
    obfuscated: str
    technique: str = ""
    technique_plausibile: Optional[bool] = None
    techniques_requested: list[str] = field(default_factory=list)
    techniques_detected: list[str] = field(default_factory=list)
    techniques_failed: list[str] = field(default_factory=list)


@dataclass
class ObfuscationResult:
    """Output dell'Agente Offuscatore, inclusi payload saltati e fallimenti."""

    vuln_type: str
    items: list[ObfuscatedPayload] = field(default_factory=list)
    model: str = ""
    temperature: float = 0.0
    raw_model_output: str = ""
    # ID dei payload per cui nessuna trasformazione e' stata completata.
    skipped_payloads: list[str] = field(default_factory=list)
    # Motivazione associata a ciascun payload/ID saltato.
    failure_reasons: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)
