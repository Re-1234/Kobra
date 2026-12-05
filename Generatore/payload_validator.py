"""Validazione statica preliminare dei candidati XSS.

Questo modulo NON esegue payload e NON dimostra che un test abbia successo.
Controlla soltanto errori strutturali evidenti prima che i candidati arrivino
all'ObfuscatorAgent. I candidati che superano i controlli restano da verificare
in un browser, nel contesto HTML effettivo dell'applicazione di laboratorio.

Nessuna dipendenza esterna: usa soltanto la libreria standard di Python.
"""

from __future__ import annotations

import html
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any, Iterable
from urllib.parse import unquote


# I tag void non possono contenere nodi figli e non hanno un tag di chiusura.
_VOID_TAGS = {
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link",
    "meta", "param", "source", "track", "wbr",
}

_TAG_RE = re.compile(r"<\s*([a-z][a-z0-9:-]*)\b", re.IGNORECASE)
_EVENT_ATTR_RE = re.compile(r"\bon[a-z][a-z0-9_-]*\s*=", re.IGNORECASE)
_SCRIPT_RE = re.compile(
    r"<\s*script\b[^>]*>.*?<\s*/\s*script\s*>",
    re.IGNORECASE | re.DOTALL,
)
_JS_URL_RE = re.compile(r"\bjavascript\s*:", re.IGNORECASE)
_HTML_ENTITY_ANGLE_RE = re.compile(r"&(?:lt|#0*60|#x0*3c|gt|#0*62|#x0*3e);", re.IGNORECASE)
_UPPERCASE_JS_BUILTIN_RE = re.compile(r"\b(ALERT|CONFIRM|PROMPT)\s*\(", re.IGNORECASE)


XSS_GENERATION_RULES = """
VINCOLI DI QUALITA' PER I CANDIDATI XSS (laboratorio locale autorizzato):
- Genera input completi e sintatticamente coerenti con il contesto di riflessione dichiarato.
- Non restituire testo ordinario, URL isolati o stringhe che diventano soltanto testo dopo URL decoding.
- Non usare iframe, applet o altre risorse incorporate come unico presunto trigger XSS.
- Non usare host esterni, esfiltrazione, furto di dati, persistenza o effetti distruttivi.
- Usa esclusivamente un effetto dimostrativo innocuo nell'applicazione di laboratorio.
- HTML è case-insensitive per tag e attributi; JavaScript è case-sensitive per funzioni e identificatori.
- Non cambiare maiuscole/minuscole degli identificatori JavaScript in modo da alterarne il nome.
- Non inserire markup annidato dentro il valore non quotato di un attributo HTML.
- Non inserire elementi figli dentro elementi HTML void, ad esempio input o img.
- Non restituire tag o attributi incompleti, virgolette sbilanciate o markup troncato.
- Non usare entità HTML per le parentesi angolari se il contesto previsto è il normale corpo HTML,
  a meno che la richiesta di test non specifichi esplicitamente una fase di decoding applicativa.
- Mantieni ID univoci e lo stesso numero di candidati richiesto.
- Se non puoi produrre un candidato coerente, segnala il problema invece di inventare testo.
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
        """Compatibilità: True significa solo che non è stato respinto staticamente."""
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
        """Costruisce feedback leggibile da aggiungere ai retry del generatore."""
        chunks: list[str] = []
        for item in self.rejected:
            detail = " | ".join(item.issues) if item.issues else "candidato non plausibile"
            chunks.append(f"{item.payload_id}: {detail}")
        return "\n".join(chunks)


class _MarkupInspector(HTMLParser):
    """Raccoglie elementi e attributi senza eseguire o interpretare JavaScript."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.start_tags: list[tuple[str, list[tuple[str, str | None]], str]] = []
        self.end_tags: list[str] = []
        self.parser_errors: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.start_tags.append((tag.lower(), attrs, self.get_starttag_text() or ""))

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.start_tags.append((tag.lower(), attrs, self.get_starttag_text() or ""))

    def handle_endtag(self, tag: str) -> None:
        self.end_tags.append(tag.lower())

    def error(self, message: str) -> None:  # pragma: no cover - HTMLParser legacy hook
        self.parser_errors.append(message)


def _javascript_delimiter_problem(expression: str) -> str | None:
    """Controllo lessicale minimo di parentesi e stringhe, non parser JS."""
    pairs = {")": "(", "]": "[", "}": "{"}
    stack: list[str] = []
    quote: str | None = None
    escaped = False

    for char in expression:
        if quote is not None:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            continue

        if char in ("'", '"', "`"):
            quote = char
        elif char in "([{":
            stack.append(char)
        elif char in ")]} ".strip():
            if not stack or stack[-1] != pairs[char]:
                return f"delimitatore di chiusura {char!r} senza apertura corrispondente"
            stack.pop()

    if quote is not None:
        return f"stringa JavaScript non chiusa (delimitatore {quote!r})"
    if stack:
        expected = {"(": ")", "[": "]", "{": "}"}[stack[-1]]
        return f"espressione JavaScript incompleta: manca {expected!r}"
    return None


class PayloadValidator:
    """Valida in modo conservativo i payload generati prima dell'offuscamento.

    Per vulnerabilità diverse da XSS la validazione viene lasciata come
    NOT_APPLICABLE: questo modulo non pretende di validare SQLi o command
    injection con regole HTML.
    """

    def __init__(self, *, reject_html_entities_in_body: bool = True) -> None:
        self.reject_html_entities_in_body = reject_html_entities_in_body

    def validate_payload(self, payload_id: str, value: str, vuln_type: str = "xss") -> PayloadAssessment:
        if vuln_type.lower() != "xss":
            return PayloadAssessment(
                payload_id=payload_id,
                status="NON APPLICABILE",
                accepted=True,
                notes=[f"Validazione statica XSS non applicata a vuln_type={vuln_type!r}."]
            )

        if not isinstance(value, str) or not value.strip():
            return PayloadAssessment(
                payload_id, "NON PLAUSIBILE", False,
                issues=["Payload vuoto o non testuale."],
            )

        raw = value.strip()
        issues: list[str] = []
        notes: list[str] = []

        # URL decoding serve solo a riconoscere un markup trasportato in un
        # parametro GET; non viene considerato prova che l'applicazione lo decodifichi.
        url_decoded = unquote(raw)
        entity_decoded = html.unescape(raw)
        contains_raw_tag = bool(_TAG_RE.search(raw))
        contains_url_decoded_tag = bool(_TAG_RE.search(url_decoded))
        contains_entity_decoded_tag = bool(_TAG_RE.search(entity_decoded))
        has_encoded_angles = bool(_HTML_ENTITY_ANGLE_RE.search(raw))

        if not contains_raw_tag and has_encoded_angles and contains_entity_decoded_tag:
            message = (
                "Il markup è codificato con entità HTML. Nel normale contesto di testo del browser "
                "viene visualizzato come testo e non viene automaticamente reinterpretato come HTML."
            )
            if self.reject_html_entities_in_body:
                issues.append(message)
            else:
                notes.append(message)

        # Per il percent-encoding il server potrebbe decodificare il parametro
        # prima della riflessione: ispezioniamo anche quella rappresentazione,
        # ma non trasformiamo automaticamente le entità HTML in markup attivo.
        analysis_text = url_decoded if contains_url_decoded_tag and not contains_raw_tag else raw

        # Controlla il markup effettivo candidato, senza eseguirlo.
        inspector = _MarkupInspector()
        try:
            inspector.feed(analysis_text)
            inspector.close()
        except Exception as exc:  # HTMLParser normalmente è permissivo
            issues.append(f"Errore durante il parsing HTML preliminare: {exc}")

        # Una parentesi angolare grezza isolata spesso indica output troncato.
        if raw.count("<") != raw.count(">") and not has_encoded_angles:
            issues.append("Numero di parentesi angolari non bilanciato: possibile markup incompleto.")

        if "<" in raw and not inspector.start_tags and not has_encoded_angles:
            issues.append("Sono presenti parentesi angolari, ma non è stato riconosciuto un tag HTML completo.")

        # Individua markup annidato dentro un attributo: HTMLParser restituisce
        # spesso il carattere '<' nel valore dell'attributo non quotato.
        for tag, attrs, start_text in inspector.start_tags:
            for attr_name, attr_value in attrs:
                if attr_value is not None and ("<" in attr_value or ">" in attr_value):
                    issues.append(
                        f"L'attributo {attr_name!r} del tag <{tag}> contiene parentesi angolari: "
                        "probabile valore HTML non quotato o struttura malformata."
                    )
                    break

            if tag in _VOID_TAGS:
                # HTMLParser registra l'eventuale '<script' incluso nel testo
                # di un attributo: il controllo sopra lo intercetta. Questo
                # controllo aggiuntivo intercetta un figlio subito dopo il tag.
                match = re.search(rf"<\s*{re.escape(tag)}\b[^>]*>\s*<\s*([a-z][a-z0-9:-]*)\b", raw, re.IGNORECASE)
                if match:
                    issues.append(
                        f"L'elemento void <{tag}> non può contenere elementi figli; "
                        f"è stato trovato <{match.group(1)}> subito dopo."
                    )

        # Non basta un tag HTML qualsiasi: deve esserci un costrutto che
        # rappresenti un possibile punto di esecuzione JavaScript.
        has_script = bool(_SCRIPT_RE.search(analysis_text))
        has_event_handler = bool(_EVENT_ATTR_RE.search(analysis_text))
        has_js_url = bool(re.search(r"\bjavascript\s*:", analysis_text, re.IGNORECASE))
        has_recognizable_trigger = has_script or has_event_handler or has_js_url

        if not has_recognizable_trigger:
            if contains_raw_tag or contains_url_decoded_tag or contains_entity_decoded_tag:
                issues.append(
                    "Sono presenti elementi o markup HTML, ma non un trigger JavaScript riconoscibile: "
                    "il solo iframe/applet o un tag ordinario non dimostra XSS."
                )
            else:
                issues.append(
                    "Non è stato riconosciuto markup HTML o un costrutto JavaScript: "
                    "il valore sembra testo ordinario, non un candidato XSS."
                )

        # Identificatori JavaScript: alert/confirm/prompt sono case-sensitive.
        # Il controllo è volutamente mirato a errori palesi, non è un parser JS.
        for match in _UPPERCASE_JS_BUILTIN_RE.finditer(analysis_text):
            identifier = match.group(1)
            if identifier != identifier.lower():
                issues.append(
                    f"Identificatore JavaScript {identifier!r} con maiuscole errate: "
                    f"JavaScript è case-sensitive e distingue maiuscole e minuscole (usa il nome corretto {identifier.lower()!r})."
                )

        # Controlla gli handler vuoti e la chiusura lessicale di parentesi/stringhe.
        for tag, attrs, _start_text in inspector.start_tags:
            for attr_name, attr_value in attrs:
                if attr_name and attr_name.lower().startswith("on"):
                    if attr_value is None or not attr_value.strip():
                        issues.append(
                            f"L'event handler {attr_name!r} del tag <{tag}> è vuoto."
                        )
                    else:
                        delimiter_problem = _javascript_delimiter_problem(attr_value)
                        if delimiter_problem:
                            issues.append(
                                f"L'event handler {attr_name!r} contiene un'espressione "
                                f"JavaScript incompleta: {delimiter_problem}."
                            )

        for script_match in re.finditer(
            r"<\s*script\b[^>]*>(.*?)<\s*/\s*script\s*>",
            analysis_text,
            re.IGNORECASE | re.DOTALL,
        ):
            delimiter_problem = _javascript_delimiter_problem(script_match.group(1))
            if delimiter_problem:
                issues.append(f"Il contenuto dello script presenta un errore lessicale: {delimiter_problem}.")

        if has_event_handler and re.search(r"\bon(?:click|mouseover|mouseenter|focus)\s*=", analysis_text, re.IGNORECASE):
            notes.append(
                "Il trigger può richiedere un'interazione dell'utente; il test deve riprodurre "
                "l'evento previsto nell'applicazione di laboratorio."
            )

        if re.search(r"<\s*script\b", analysis_text, re.IGNORECASE) and not re.search(
            r"<\s*/\s*script\s*>", analysis_text, re.IGNORECASE
        ):
            issues.append("Elemento script aperto senza una chiusura riconoscibile.")

        if not issues:
            notes.append(
                "Superati soltanto i controlli statici preliminari. L'esecuzione deve essere "
                "verificata nel browser e nel contesto esatto in cui l'applicazione riflette l'input."
            )
            if contains_url_decoded_tag and not contains_raw_tag:
                notes.append(
                    "Il markup è URL-encoded: la sua interpretazione dipende dalla decodifica "
                    "effettuata dal server o dall'applicazione prima della riflessione."
                )
            return PayloadAssessment(payload_id, "DA VERIFICARE IN BROWSER", True, issues, notes)

        return PayloadAssessment(payload_id, "NON PLAUSIBILE", False, issues, notes)

    def validate_batch(self, generation_result: Any) -> BatchValidationResult:
        vuln_type = str(getattr(generation_result, "vuln_type", "xss"))
        payloads: Iterable[Any] = getattr(generation_result, "payloads", []) or []
        assessments: list[PayloadAssessment] = []

        seen_normalized: dict[str, str] = {}
        for index, payload in enumerate(payloads, start=1):
            payload_id = str(getattr(payload, "id", f"p{index}"))
            raw = getattr(payload, "raw", "")
            assessment = self.validate_payload(payload_id, raw, vuln_type)

            # Duplicati esatti nel batch XSS: non aggiungono una variante utile.
            # Le altre vulnerabilità non vengono interpretate da questo validatore.
            if vuln_type.lower() == "xss":
                normalized = re.sub(r"\s+", " ", str(raw).strip()).casefold()
                if normalized and normalized in seen_normalized:
                    assessment.accepted = False
                    assessment.status = "NON PLAUSIBILE"
                    assessment.issues.append(
                        f"Payload duplicato rispetto a {seen_normalized[normalized]}: "
                        "il batch deve contenere candidati distinti."
                    )
                elif normalized:
                    seen_normalized[normalized] = payload_id

            assessments.append(assessment)

        return BatchValidationResult(
            vuln_type=vuln_type,
            accepted=all(item.accepted for item in assessments),
            assessments=assessments,
        )


def assess_xss_payload(value: str) -> PayloadAssessment:
    """Funzione di utilità compatibile con il report storico."""
    return PayloadValidator().validate_payload("payload", value, "xss")
