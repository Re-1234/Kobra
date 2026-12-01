"""
models.py
---------
Modello dati condiviso tra i vari agenti dell'architettura
(Agente Generatore, Agente Offuscatore, Orchestrator).

Tenere queste classi in un modulo a parte evita duplicazioni e rende
esplicito il "contratto" tra gli stadi della pipeline.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict


@dataclass
class PayloadCandidate:
    """Un singolo payload, cosi' come prodotto dall'Agente Generatore."""
    id: str
    raw: str
    technique_hint: str = ""


@dataclass
class GenerationResult:
    """Output completo dell'Agente Generatore per una richiesta."""
    vuln_type: str
    context: str
    payloads: list[PayloadCandidate] = field(default_factory=list)
    model: str = ""
    temperature: float = 0.0
    raw_model_output: str = ""  # utile per debug e documentazione di tesi

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ObfuscatedPayload:
    """Una singola variante offuscata, collegata al payload originale tramite original_id."""
    original_id: str
    obfuscated: str
    technique: str = ""


@dataclass
class ObfuscationResult:
    """Output completo dell'Agente Offuscatore per un GenerationResult in ingresso."""
    vuln_type: str
    items: list[ObfuscatedPayload] = field(default_factory=list)
    model: str = ""
    temperature: float = 0.0
    raw_model_output: str = ""

    def to_dict(self) -> dict:
        return asdict(self)