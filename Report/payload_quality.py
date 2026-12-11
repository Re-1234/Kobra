"""Wrapper di compatibilità per i controlli statici XSS del modulo Generatore.

Mantiene l'interfaccia storica di Report.payload_quality delegando
a Generatore.payload_validator per evitare definizioni duplicate o divergenti.
"""

from __future__ import annotations

from Generatore.payload_validator import (
    XSS_GENERATION_RULES,
    PayloadAssessment,
    assess_xss_payload,
)

__all__ = ["XSS_GENERATION_RULES", "PayloadAssessment", "assess_xss_payload"]