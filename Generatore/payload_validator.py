"""Controllo statico XSS essenziale, compatibile con il flusso originario Kobra.

Il controllo riconosce markup e trigger JavaScript evidenti. Non usa HTMLParser
per imporre una grammatica HTML rigida: il parsing del browser e il contesto di
riflessione possono differire, quindi l'esito resta preliminare e va verificato
nel browser del laboratorio.
"""

from __future__ import annotations

import html
import re
from dataclasses import dataclass, field
from typing import Any, Iterable
from urllib.parse import unquote

_TAG_RE = re.compile(r"<\s*[a-z][a-z0-9:-]*\b", re.IGNORECASE)
_EVENT_RE = re.compile(r"\bon[a-z][a-z0-9_-]*\s*=", re.IGNORECASE)
_SCRIPT_RE = re.compile(
    r"<\s*script\b[^>]*>.*?<\s*/\s*script\s*>",
    re.IGNORECASE | re.DOTALL,
)
_JS_URL_RE = re.compile(r"\bjavascript\s*:", re.IGNORECASE)

XSS_GENERATION_RULES = """
VINCOLI DI QUALITA' PER I CANDIDATI XSS (laboratorio locale autorizzato):
- Genera input completi e coerenti con il contesto di riflessione dichiarato.
- Ogni candidato deve contenere un trigger JavaScript dimostrativo e innocuo.
- Non generare iframe/applet o tag ordinari privi di un trigger JavaScript.
- Non usare host esterni, esfiltrazione, furto di dati, persistenza o effetti distruttivi.
- Usa esclusivamente un effetto dimostrativo innocuo nell'applicazione di laboratorio.
- JavaScript è case-sensitive: non alterare la capitalizzazione delle funzioni.
- Le varianti devono essere distinte; non introdurre markup incompleto intenzionalmente.
- Se il contesto non è specificato, dichiara l'ipotesi nel campo technique_hint.
""".strip()


@dataclass(slots=True)
class PayloadAssessment:
    payload_id: str
    status: str
    accepted: bool
    issues: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def plausible(self) -> bool:
        return self.accepted


@dataclass(slots=True)
class BatchValidationResult:
    vuln_type: str
    accepted: bool
    assessments: list[PayloadAssessment] = field(default_factory=list)

    @property
    def rejected(self) -> list[PayloadAssessment]:
        return [item for item in self.assessments if not item.accepted]

    def feedback_text(self) -> str:
        return "\n".join(
            f"{item.payload_id}: " + (" | ".join(item.issues) or "candidato non plausibile")
            for item in self.rejected
        )


def assess_xss_payload(value: str) -> PayloadAssessment:
    """Valutazione lessicale minima; non esegue né simula il browser."""
    return PayloadValidator().validate_payload("payload", value, "xss")


class PayloadValidator:
    """Valida solo la presenza di una struttura XSS riconoscibile."""

    def validate_payload(
        self,
        payload_id: str,
        value: str,
        vuln_type: str = "xss",
    ) -> PayloadAssessment:
        if vuln_type.strip().lower() != "xss":
            return PayloadAssessment(
                payload_id, "NON APPLICABILE", True,
                notes=[f"Validazione XSS non applicata a vuln_type={vuln_type!r}."]
            )

        if not isinstance(value, str) or not value.strip():
            return PayloadAssessment(
                payload_id, "NON PLAUSIBILE", False,
                issues=["Payload vuoto o non testuale."],
            )

        raw = value.strip()
        decoded = unquote(html.unescape(raw))
        has_tag = bool(_TAG_RE.search(decoded))
        has_trigger = bool(
            _SCRIPT_RE.search(decoded)
            or _EVENT_RE.search(decoded)
            or _JS_URL_RE.search(decoded)
        )
        issues: list[str] = []
        notes: list[str] = []

        if not has_tag:
            issues.append("Non è stato riconosciuto un tag HTML completo: il valore sembra testo ordinario.")
        elif not has_trigger:
            issues.append(
                "Sono presenti elementi o markup HTML, ma non un trigger JavaScript riconoscibile."
            )

        if re.search(r"\b(ALERT|CONFIRM|PROMPT)\s*\(", decoded):
            issues.append(
                "Nome di funzione JavaScript con maiuscole non corrette: gli identificatori sono case-sensitive."
            )

        if not issues:
            notes.append(
                "Superato il controllo statico minimo. Questo non dimostra l'esecuzione: "
                "verificare il comportamento nel browser e nel contesto effettivo del laboratorio."
            )
            if decoded != raw:
                notes.append(
                    "Il valore contiene codifiche; l'interpretazione dipende dalle fasi di decoding dell'applicazione."
                )
            return PayloadAssessment(
                payload_id, "DA VERIFICARE IN BROWSER", True, issues, notes
            )

        return PayloadAssessment(payload_id, "NON PLAUSIBILE", False, issues, notes)

    def validate_batch(self, generation_result: Any) -> BatchValidationResult:
        vuln_type = str(getattr(generation_result, "vuln_type", "xss"))
        payloads: Iterable[Any] = getattr(generation_result, "payloads", []) or []
        assessments: list[PayloadAssessment] = []
        seen: dict[str, str] = {}

        for index, candidate in enumerate(payloads, start=1):
            payload_id = str(getattr(candidate, "id", f"p{index}"))
            raw = getattr(candidate, "raw", "")
            assessment = self.validate_payload(payload_id, raw, vuln_type)

            if vuln_type.strip().lower() == "xss":
                fingerprint = re.sub(r"\s+", " ", str(raw).strip()).casefold()
                if fingerprint and fingerprint in seen:
                    assessment.accepted = False
                    assessment.status = "NON PLAUSIBILE"
                    assessment.issues.append(
                        f"Candidato duplicato rispetto a {seen[fingerprint]}."
                    )
                elif fingerprint:
                    seen[fingerprint] = payload_id

            assessments.append(assessment)

        return BatchValidationResult(
            vuln_type=vuln_type,
            accepted=all(item.accepted for item in assessments),
            assessments=assessments,
        )
