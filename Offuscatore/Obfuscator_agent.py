"""Agente Offuscatore con feedback correttivo specifico per singolo payload.

Le trasformazioni sono richieste a un LLM, una tecnica per chiamata.
La validazione locale controlla forma HTML e indicatori delle tecniche; non
certifica equivalenza semantica, esecuzione nel browser o superamento di filtri.
"""

from __future__ import annotations

import html
import json
import logging
import re
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional
from urllib.parse import unquote

import requests

from Models import GenerationResult, ObfuscatedPayload, ObfuscationResult, PayloadCandidate
from Offuscatore.techinique_planner import (
    TECHNIQUES,
    TECHNIQUE_APPLICATION_ORDER,
    build_technique_plan,
    normalise_technique_name,
)

logger = logging.getLogger(__name__)


@dataclass
class ObfuscatorAgentConfig:
    ollama_host: str = "http://localhost:11434"
    model: str = "llama3.2"
    temperature: float = 0.4
    top_p: float = 0.9
    max_retries: int = 5          # era 3: più margine per correggersi col feedback
    retry_backoff_seconds: float = 2.0
    request_timeout_seconds: int = 180
    output_dir: str = "output/obfuscated_payloads"
    save_json: bool = False
    retry_on_technique_mismatch: bool = True

# ------------------------- parsing HTML statico -----------------------------

@dataclass(frozen=True)
class _Attribute:
    name: str
    value: Optional[str]


@dataclass(frozen=True)
class _Tag:
    name: str
    closing: bool
    attributes: tuple[_Attribute, ...]


_VOID_ELEMENTS = {
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link",
    "meta", "param", "source", "track", "wbr",
}
_ATTR_NAME_RE = re.compile(r"[A-Za-z_:][A-Za-z0-9:._-]*\Z")
_TAG_NAME_RE = re.compile(r"[A-Za-z][A-Za-z0-9:-]*\Z")
_ENCODING_RE = re.compile(
    r"(?:&#(?:x[0-9a-f]+|[0-9]+);|&(?:lt|gt|quot|apos|amp);|%[0-9a-f]{2}|\\u[0-9a-f]{4})",
    re.IGNORECASE,
)


def _decode_common_encodings(value: str) -> str:
    """Decodifica pochi livelli per l'analisi; non modifica il payload esportato."""
    current = value
    for _ in range(2):
        decoded = unquote(html.unescape(current))
        if decoded == current:
            break
        current = decoded
    return current


def _scan_html(value: str) -> list[_Tag]:
    """Scanner HTML conservativo per frammenti: segnala nomi/attributi malformati.

    Non è un parser HTML5 completo. È intenzionalmente usato come controllo
    statico preliminare, non come prova di come ogni browser costruirà il DOM.
    """
    tags: list[_Tag] = []
    i = 0
    length = len(value)

    while i < length:
        start = value.find("<", i)
        if start < 0:
            break

        if value.startswith("<!--", start):
            end_comment = value.find("-->", start + 4)
            if end_comment < 0:
                raise ValueError("Commento HTML non chiuso")
            i = end_comment + 3
            continue

        # Doctype, dichiarazioni e processing instructions non sono tag normali.
        if start + 1 < length and value[start + 1] in "!?":
            end_decl = value.find(">", start + 2)
            if end_decl < 0:
                raise ValueError("Dichiarazione HTML non chiusa")
            i = end_decl + 1
            continue

        j = start + 1
        closing = False
        if j < length and value[j] == "/":
            closing = True
            j += 1

        name_start = j
        while j < length and not value[j].isspace() and value[j] not in "/>":
            if value[j] == "<":
                raise ValueError("Carattere '<' inatteso dentro il nome di un tag")
            j += 1
        raw_name = value[name_start:j]
        if not raw_name:
            # Un '<' testuale non seguito da un tag può appartenere al testo.
            i = start + 1
            continue
        if not _TAG_NAME_RE.fullmatch(raw_name):
            raise ValueError(
                f"Nome del tag HTML non valido: {raw_name!r}. "
                "Controlla spazi tra nome del tag e attributi e non alterare il nome."
            )

        tag_name = raw_name.lower()
        attrs: list[_Attribute] = []

        if closing:
            while j < length and value[j].isspace():
                j += 1
            if j >= length or value[j] != ">":
                raise ValueError(f"Tag di chiusura </{raw_name}> con contenuto inatteso")
            i = j + 1
            tags.append(_Tag(tag_name, True, ()))
            continue

        # Attributi di un tag di apertura.
        tag_closed = False
        while j < length:
            while j < length and value[j].isspace():
                j += 1
            if j >= length:
                break
            if value[j] == ">":
                j += 1
                tag_closed = True
                break
            if value[j] == "/" and j + 1 < length and value[j + 1] == ">":
                j += 2
                tag_closed = True
                break

            attr_start = j
            while j < length and not value[j].isspace() and value[j] not in "=/>":
                if value[j] in "<>\"'`":
                    raise ValueError(
                        f"Carattere non valido nel nome di un attributo del tag <{tag_name}>"
                    )
                j += 1
            attr_name = value[attr_start:j]
            if not attr_name or not _ATTR_NAME_RE.fullmatch(attr_name):
                raise ValueError(
                    f"Nome di attributo non valido nel tag <{tag_name}>: {attr_name!r}"
                )

            while j < length and value[j].isspace():
                j += 1
            attr_value: Optional[str] = None
            if j < length and value[j] == "=":
                j += 1
                while j < length and value[j].isspace():
                    j += 1
                if j >= length:
                    raise ValueError(f"Valore mancante per l'attributo {attr_name!r}")

                if value[j] in "\"'":
                    quote = value[j]
                    j += 1
                    value_start = j
                    end_quote = value.find(quote, j)
                    if end_quote < 0:
                        raise ValueError(f"Virgoletta non chiusa nell'attributo {attr_name!r}")
                    attr_value = value[value_start:end_quote]
                    j = end_quote + 1
                else:
                    value_start = j
                    while j < length and not value[j].isspace() and value[j] != ">":
                        if value[j] in "<\"'`=":
                            raise ValueError(
                                f"Valore non quotato non valido per l'attributo {attr_name!r}: "
                                f"contiene {value[j]!r}. Un valore non quotato non può contenere "
                                "parentesi angolari, virgolette, backtick o '='."
                            )
                        j += 1
                    attr_value = value[value_start:j]
                    if not attr_value:
                        raise ValueError(f"Valore vuoto/non valido per l'attributo {attr_name!r}")

            attrs.append(_Attribute(attr_name.lower(), attr_value))

        if not tag_closed:
            raise ValueError(f"Tag <{tag_name}> non terminato con '>'")

        tags.append(_Tag(tag_name, False, tuple(attrs)))
        i = j

        # Evita di interpretare operatori '<' nel codice JS interno a <script> come tag HTML.
        if tag_name == "script":
            close_match = re.search(r"</\s*script\s*>", value[i:], re.IGNORECASE)
            if close_match:
                close_start = i + close_match.start()
                close_end = i + close_match.end()
                tags.append(_Tag("script", True, ()))
                i = close_end

    return tags


def _extract_js_fragments(value: str) -> list[str]:
    """Estrae valori di event handler e contenuti script per controlli euristici."""
    decoded = _decode_common_encodings(value)
    fragments: list[str] = []
    for match in re.finditer(
        r"\bon[a-z][a-z0-9_-]*\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))",
        decoded,
        re.IGNORECASE,
    ):
        fragments.append(next((part for part in match.groups() if part is not None), ""))
    fragments.extend(
        match.group(1)
        for match in re.finditer(r"<\s*script\b[^>]*>(.*?)</\s*script\s*>", decoded, re.IGNORECASE | re.DOTALL)
    )
    return fragments


def _strip_js_strings_and_comments(source: str) -> str:
    source = re.sub(r"/\*.*?\*/|//[^\r\n]*", " ", source, flags=re.DOTALL)
    source = re.sub(r"(['\"`])(?:\\.|(?!\1).)*\1", " ", source)
    return source


def _case_changed_js_identifier(original: str, transformed: str) -> Optional[tuple[str, str]]:
    """Rileva cambi di maiuscole in identificatori JS allineati (case-sensitive)."""
    old_fragments = _extract_js_fragments(original)
    new_fragments = _extract_js_fragments(transformed)
    for old_code, new_code in zip(old_fragments, new_fragments):
        old_tokens = re.findall(r"\b[A-Za-z_$][A-Za-z0-9_$]*\b", _strip_js_strings_and_comments(old_code))
        new_tokens = re.findall(r"\b[A-Za-z_$][A-Za-z0-9_$]*\b", _strip_js_strings_and_comments(new_code))
        if len(old_tokens) != len(new_tokens):
            continue
        for old, new in zip(old_tokens, new_tokens):
            if old != new and old.casefold() == new.casefold():
                return old, new
    return None


def _detect_techniques(original: str, transformed: str) -> list[str]:
    """Rileva indicatori conservativi; case-mixing vale per nomi tag/attributi.

    La funzione non usa la label fornita dall'LLM: le tecniche riportate sono
    calcolate localmente. Il rilevamento resta euristico.
    """
    detected: set[str] = set()
    old_decoded = _decode_common_encodings(original)
    new_decoded = _decode_common_encodings(transformed)

    if len(_ENCODING_RE.findall(transformed)) > len(_ENCODING_RE.findall(original)):
        detected.add("encoding")

    old_js = "\n".join(_extract_js_fragments(original))
    new_js = "\n".join(_extract_js_fragments(transformed))
    if new_js.count("`") > old_js.count("`"):
        detected.add("template-literal")
    if new_js.count("+") > old_js.count("+"):
        detected.add("concatenation")

    try:
        old_tags = _scan_html(old_decoded)
        new_tags = _scan_html(new_decoded)
    except ValueError:
        old_tags, new_tags = [], []

    # Case-mixing: soltanto nei nomi di tag e attributi, non nei valori.
    for old_tag, new_tag in zip(old_tags, new_tags):
        if old_tag.name == new_tag.name:
            # I nomi sono già normalizzati dal parser; confronto raw spelling
            # tramite la stringa originale viene effettuato nella funzione dedicata.
            pass
    if _has_html_identifier_case_change(old_decoded, new_decoded):
        detected.add("case-mixing")

    old_names = [tag.name for tag in old_tags if not tag.closing]
    new_names = [tag.name for tag in new_tags if not tag.closing]
    old_has_script = "script" in old_names
    new_has_non_script_event_tag = any(
        not tag.closing and tag.name != "script" and any(attr.name.startswith("on") for attr in tag.attributes)
        for tag in new_tags
    )
    if old_has_script and "script" not in new_names and new_has_non_script_event_tag:
        detected.add("attribute-usage")

    return [name for name in TECHNIQUES if name in detected]


def _has_html_identifier_case_change(original_decoded: str, transformed_decoded: str) -> bool:
    """Confronta spelling di tag/attributi per posizione, ignorando i valori."""
    def extract(source: str) -> list[tuple[str, list[str]]]:
        items: list[tuple[str, list[str]]] = []
        # Parsing semplificato, usato solo per preservare lo spelling originale.
        tag_re = re.compile(r"<\s*(?![!/])([A-Za-z][A-Za-z0-9:-]*)([^<>]*?)>")
        attr_re = re.compile(r"(?:^|\s)([A-Za-z_:][A-Za-z0-9:._-]*)\s*(?:=|(?=\s|$))")
        for match in tag_re.finditer(source):
            tag_name = match.group(1)
            tail = match.group(2)
            attrs = [m.group(1) for m in attr_re.finditer(tail)]
            items.append((tag_name, attrs))
        return items

    old_items = extract(original_decoded)
    new_items = extract(transformed_decoded)
    for (old_tag, old_attrs), (new_tag, new_attrs) in zip(old_items, new_items):
        if old_tag.lower() == new_tag.lower() and old_tag != new_tag:
            return True
        old_by_lower = {name.lower(): name for name in old_attrs}
        new_by_lower = {name.lower(): name for name in new_attrs}
        for normalized in old_by_lower.keys() & new_by_lower.keys():
            if old_by_lower[normalized] != new_by_lower[normalized]:
                return True
    return False


def _validate_payload_shape(payload: str, original: str, vuln_type: str) -> None:
    if not isinstance(payload, str) or not payload.strip():
        raise ValueError("Il payload restituito è vuoto o non testuale")
    if payload.strip() == original.strip():
        raise ValueError("Payload restituito senza trasformazioni")

    if vuln_type.lower() == "xss":
        decoded = _decode_common_encodings(payload)
        # Esempio: <input value=<script>... è errato perché '<' compare in un
        # valore di attributo non quotato. Lo scanner fornisce il dettaglio.
        try:
            _scan_html(decoded)
        except ValueError as exc:
            raise ValueError(f"Markup HTML non valido: {exc}") from exc

        js_case_error = _case_changed_js_identifier(original, payload)
        if js_case_error:
            old_identifier, new_identifier = js_case_error
            raise ValueError(
                f"Identificatore JavaScript {old_identifier!r} modificato in {new_identifier!r}: "
                "JavaScript distingue maiuscole e minuscole. Non cambiare il case degli "
                "identificatori JavaScript; limita il case-mixing ai nomi HTML."
            )

    # Controllo conservativo delle virgolette esterne. Gli escape vengono ignorati.
    for quote in ("'", '"'):
        unescaped_count = len(re.findall(rf"(?<!\\){re.escape(quote)}", payload))
        if unescaped_count % 2:
            raise ValueError(f"Virgolette {quote} non bilanciate: possibile output troncato")


def _technique_feedback(
    original: str,
    previous_output: str,
    technique: str,
    detected: list[str],
    validation_error: str,
) -> str:
    """Restituisce un messaggio diagnostico mirato per la tecnica richiesta."""
    guidance = {
        "case-mixing": (
            "La trasformazione richiesta deve essere riconoscibile nei nomi di tag o attributi HTML. "
            "Non modificare valori come href/src, numeri o identificatori JavaScript: JavaScript è case-sensitive."
        ),
        "encoding": (
            "Il validatore non ha rilevato una codifica aggiunta rispetto all'input. "
            "Mantieni il frammento completo e applica una codifica coerente, senza troncare o corrompere il markup."
        ),
        "attribute-usage": (
            "La trasformazione non è stata riconosciuta come cambio strutturale rispetto all'input. "
            "Non limitarti a rinominare la tecnica: mantieni un HTML ben formato e non inventare attributi/tag."
        ),
        "template-literal": (
            "Non è stato rilevato un template literal nel frammento JavaScript. "
            "Non inserire backtick in testo HTML o in attributi non-JavaScript."
        ),
        "concatenation": (
            "Non è stata rilevata una concatenazione aggiunta nel frammento JavaScript. "
            "Non aggiungere il carattere '+' fuori da un'espressione JavaScript."
        ),
    }
    explanation = guidance.get(technique, "La tecnica richiesta non è stata riconosciuta dal validatore.")
    detected_text = ", ".join(detected) if detected else "nessuna"
    return (
        f"Validazione fallita per l'ID corrente. Tecnica richiesta: {technique}. "
        f"Tecniche rilevate finora: {detected_text}. Errore specifico: {validation_error}. "
        f"Diagnostica per questa tecnica: {explanation} "
        "Correggi soltanto il campo obfuscated dell'elemento corrente. Conserva l'ID originale, "
        "non cambiare il contenuto non necessario e non dichiarare una tecnica non applicata. "
        "Restituisci esclusivamente il JSON nel formato già richiesto dal messaggio iniziale. "
        f"Payload di partenza: {original}. Ultimo output da correggere: {previous_output}."
    )


def _extract_obfuscated_value(raw_output: str, payload_id: str) -> str:
    try:
        parsed = json.loads(raw_output)
        values = parsed.get("obfuscated", [])
        for item in values:
            if isinstance(item, dict) and str(item.get("original_id", "")) == payload_id:
                value = item.get("obfuscated", "")
                return value if isinstance(value, str) else repr(value)
    except (ValueError, TypeError, AttributeError):
        pass
    return "(output non estraibile dal JSON ricevuto)"


class ObfuscatorAgent:
    def __init__(
        self,
        config: ObfuscatorAgentConfig,
        prompt_builder: Callable[[list[PayloadCandidate], Optional[str]], list[dict]],
    ):
        if config.max_retries < 1:
            raise ValueError("max_retries deve essere almeno 1")
        self.config = config
        self.prompt_builder = prompt_builder
        self._last_raw_output = ""
        Path(self.config.output_dir).mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _append_correction(
        messages: list[dict],
        raw_output: str,
        original_payload: str,
        previous_output: str,
        payload_id: str,
        reason: str,
        technique: str,
        detected: Optional[list[str]] = None,
    ) -> list[dict]:
        corrected = [dict(message) for message in messages]
        if raw_output:
            corrected.append({"role": "assistant", "content": raw_output})
        feedback = _technique_feedback(
            original_payload,
            previous_output,
            technique,
            detected or [],
            reason,
        )
        feedback += f"\nID da mantenere esattamente: {payload_id}."
        corrected.append({"role": "user", "content": feedback})
        return corrected

    def obfuscate(
        self,
        generation_result: GenerationResult,
        technique_hint: Optional[str] = None,
    ) -> ObfuscationResult:
        """Applica una singola tecnica a un singolo payload, con feedback correttivo."""
        if len(generation_result.payloads) != 1:
            raise ValueError("obfuscate() richiede un solo payload; usare obfuscate_each() per un lotto")

        requested = self._parse_technique_hint(technique_hint)
        if len(requested) != 1:
            raise ValueError("obfuscate() richiede esattamente una tecnica per chiamata")

        payload = generation_result.payloads[0]
        technique = requested[0]
        messages = self.prompt_builder(generation_result.payloads, technique)
        last_error: Optional[Exception] = None

        for attempt in range(1, self.config.max_retries + 1):
            raw_output = ""
            try:
                raw_output = self._call_ollama(messages)
                self._last_raw_output = raw_output
                result = self._parse_output(raw_output, generation_result, requested)
                item = result.items[0]
                if item.technique_plausibile is not True:
                    details = (
                        f"tecnica richiesta={technique}; tecniche rilevate="
                        f"{item.techniques_detected}; non rilevate={item.techniques_failed}"
                    )
                    raise ValueError(details)

                if self.config.save_json:
                    self._persist(result)
                logger.info(
                    "Tecnica applicata e verificata euristicamente: payload=%s tecnica=%s tentativo=%d",
                    payload.id,
                    technique,
                    attempt,
                )
                return result

            except (ValueError, json.JSONDecodeError) as exc:
                last_error = exc
                previous_output = _extract_obfuscated_value(raw_output, payload.id) if raw_output else "(nessuna risposta ricevuta)"
                detected_now = _detect_techniques(payload.raw, previous_output) if raw_output else []
                logger.warning(
                    "Tentativo %d/%d non superato per payload=%s tecnica=%s: %s",
                    attempt,
                    self.config.max_retries,
                    payload.id,
                    technique,
                    exc,
                )
                if attempt < self.config.max_retries and self.config.retry_on_technique_mismatch:
                    messages = self._append_correction(
                        messages=messages,
                        raw_output=raw_output,
                        original_payload=payload.raw,
                        previous_output=previous_output,
                        payload_id=payload.id,
                        reason=str(exc),
                        technique=technique,
                        detected=detected_now,
                    )
                    time.sleep(self.config.retry_backoff_seconds * attempt)

            except requests.RequestException as exc:
                last_error = exc
                logger.warning(
                    "Tentativo %d/%d fallito (errore Ollama) per payload=%s tecnica=%s: %s",
                    attempt,
                    self.config.max_retries,
                    payload.id,
                    technique,
                    exc,
                )
                if attempt < self.config.max_retries:
                    time.sleep(self.config.retry_backoff_seconds * attempt)

        raise RuntimeError(
            f"Tecnica {technique!r} non applicata dopo {self.config.max_retries} tentativi "
            f"per payload={payload.id}"
        ) from last_error

    def _parse_technique_hint(self, technique_hint: Optional[str]) -> list[str]:
        if not technique_hint:
            return []
        parts = re.split(r"\s*[;|]\s*", technique_hint)
        result: list[str] = []
        for part in parts:
            if not part.strip():
                continue
            canonical = normalise_technique_name(part)
            if canonical not in result:
                result.append(canonical)
        return result

    def obfuscate_each(
        self,
        generation_result: GenerationResult,
        technique_hint: Optional[str] = None,
        technique_plan: Optional[dict[str, list[str]]] = None,
        plan_seed: Optional[int] = None,
    ) -> ObfuscationResult:
        if not generation_result.payloads:
            raise ValueError("generation_result non contiene payload da offuscare")

        if technique_plan is None:
            if technique_hint:
                manual = self._parse_technique_hint(technique_hint)
                if not manual:
                    raise ValueError(f"technique_hint non riconosciuto: {technique_hint!r}")
                technique_plan = {payload.id: list(manual) for payload in generation_result.payloads}
            else:
                technique_plan = build_technique_plan(
                    generation_result.payloads,
                    seed=plan_seed,
                    vuln_type=generation_result.vuln_type,
                )

        valid_ids = {payload.id for payload in generation_result.payloads}
        unknown_ids = set(technique_plan) - valid_ids
        if unknown_ids:
            raise ValueError(f"Il piano contiene ID non presenti nella generazione: {sorted(unknown_ids)}")

        all_items: list[ObfuscatedPayload] = []
        raw_outputs: list[str] = []
        skipped_payloads: list[str] = []
        failure_reasons: dict[str, str] = {}

        for payload in generation_result.payloads:
            requested: list[str] = []
            for name in technique_plan.get(payload.id, []):
                canonical = normalise_technique_name(name)
                if canonical not in requested and canonical in TECHNIQUES:
                    requested.append(canonical)
            requested = [name for name in TECHNIQUES if name in requested]

            if not requested:
                skipped_payloads.append(payload.id)
                failure_reasons[payload.id] = "nessuna tecnica candidata/applicabile assegnata"
                logger.warning("Payload %s saltato: piano senza tecniche", payload.id)
                continue

            sequence = [name for name in TECHNIQUE_APPLICATION_ORDER if name in requested]
            current_text = payload.raw
            failed_steps: list[str] = []
            detected_after_steps: list[str] = []

            logger.info("Piano offuscamento payload=%s tecniche=%s (sequenziale)", payload.id, sequence)

            for technique in sequence:
                current_candidate = PayloadCandidate(
                    id=payload.id,
                    raw=current_text,
                    technique_hint=payload.technique_hint,
                )
                single_result = GenerationResult(
                    vuln_type=generation_result.vuln_type,
                    context=generation_result.context,
                    payloads=[current_candidate],
                    model=generation_result.model,
                    temperature=generation_result.temperature,
                )
                try:
                    step_result = self.obfuscate(single_result, technique_hint=technique)
                    current_text = step_result.items[0].obfuscated
                    detected_after_steps = _detect_techniques(payload.raw, current_text)
                    if step_result.raw_model_output:
                        raw_outputs.append(step_result.raw_model_output)
                except RuntimeError as exc:
                    failed_steps.append(technique)
                    if self._last_raw_output:
                        raw_outputs.append(self._last_raw_output)
                    logger.warning(
                        "Passaggio non applicato: payload=%s tecnica=%s motivo=%s",
                        payload.id,
                        technique,
                        exc,
                    )

            if current_text.strip() == payload.raw.strip():
                skipped_payloads.append(payload.id)
                failure_reasons[payload.id] = (
                    "nessuna trasformazione riuscita; tecniche fallite: "
                    + (", ".join(failed_steps) if failed_steps else "nessuna")
                )
                logger.warning("Payload %s non esportato: %s", payload.id, failure_reasons[payload.id])
                continue

            detected_final = _detect_techniques(payload.raw, current_text)
            failed_final = [name for name in requested if name not in detected_final]
            all_items.append(
                ObfuscatedPayload(
                    original_id=payload.id,
                    obfuscated=current_text,
                    technique=" + ".join(detected_final),
                    technique_plausibile=not failed_final,
                    techniques_requested=requested,
                    techniques_detected=detected_final,
                    techniques_failed=failed_final,
                )
            )
            if failed_steps:
                failure_reasons[payload.id] = "passaggi non riusciti: " + ", ".join(failed_steps)

        result = ObfuscationResult(
            vuln_type=generation_result.vuln_type,
            items=all_items,
            model=self.config.model,
            temperature=self.config.temperature,
            raw_model_output="\n---\n".join(raw_outputs),
            skipped_payloads=skipped_payloads,
            failure_reasons=failure_reasons,
        )
        if self.config.save_json:
            self._persist(result)
        return result

    def _call_ollama(self, messages: list[dict]) -> str:
        url = f"{self.config.ollama_host.rstrip('/')}/api/chat"
        body = {
            "model": self.config.model,
            "messages": messages,
            "stream": False,
            "format": "json",
            "options": {"temperature": self.config.temperature, "top_p": self.config.top_p},
        }
        response = requests.post(url, json=body, timeout=self.config.request_timeout_seconds)
        response.raise_for_status()
        data = response.json()
        try:
            return data["message"]["content"]
        except (KeyError, TypeError) as exc:
            raise ValueError("Risposta Ollama priva di message.content") from exc

    def _parse_output(
        self,
        raw_output: str,
        generation_result: GenerationResult,
        requested_techniques: Optional[list[str]] = None,
    ) -> ObfuscationResult:
        parsed = json.loads(raw_output)
        items_raw = parsed.get("obfuscated")
        if not isinstance(items_raw, list) or len(items_raw) != 1:
            raise ValueError("Il campo 'obfuscated' deve contenere esattamente un elemento")
        if len(generation_result.payloads) != 1:
            raise ValueError("Il parser dell'Offuscatore si aspetta un solo payload")

        original_payload = generation_result.payloads[0]
        valid_id = original_payload.id
        item = items_raw[0]
        if not isinstance(item, dict) or "original_id" not in item or "obfuscated" not in item:
            raise ValueError(f"Formato elemento non riconosciuto: {item!r}")
        if str(item["original_id"]) != valid_id:
            raise ValueError(
                f"original_id={item['original_id']!r} non corrisponde all'ID atteso {valid_id!r}"
            )

        obfuscated_text = item["obfuscated"]
        if not isinstance(obfuscated_text, str):
            raise ValueError("Il campo 'obfuscated' deve essere una stringa")
        _validate_payload_shape(obfuscated_text, original_payload.raw, generation_result.vuln_type)

        requested = requested_techniques or []
        detected = _detect_techniques(original_payload.raw, obfuscated_text)
        failed = [name for name in requested if name not in detected]
        plausible: Optional[bool] = all(name in detected for name in requested) if requested else None

        return ObfuscationResult(
            vuln_type=generation_result.vuln_type,
            items=[
                ObfuscatedPayload(
                    original_id=valid_id,
                    obfuscated=obfuscated_text,
                    # La label viene dal rilevatore locale, non dalla label LLM.
                    technique=" + ".join(detected),
                    technique_plausibile=plausible,
                    techniques_requested=list(requested),
                    techniques_detected=detected,
                    techniques_failed=failed,
                )
            ],
            model=self.config.model,
            temperature=self.config.temperature,
            raw_model_output=raw_output,
        )

    def _persist(self, result: ObfuscationResult) -> None:
        filename = f"{result.vuln_type}_obfuscated_{uuid.uuid4().hex[:8]}.json"
        path = Path(self.config.output_dir) / filename
        with path.open("w", encoding="utf-8") as file:
            json.dump(result.to_dict(), file, ensure_ascii=False, indent=2)
        logger.info("Risultato salvato in %s (%d varianti)", path, len(result.items))

    def export_to_txt(self, result: ObfuscationResult, path: Optional[str] = None) -> Path:
        """Esporta un riepilogo; Orchestrator può usare result_report.py."""
        output_path = Path(path) if path else Path("output") / "risultato.txt"
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with output_path.open("w", encoding="utf-8") as file:
            for item in result.items:
                status = "OK" if item.technique_plausibile is True else "DA VERIFICARE"
                requested = ", ".join(item.techniques_requested) or "n/d"
                detected = ", ".join(item.techniques_detected) or "nessuna rilevata"
                failed = ", ".join(item.techniques_failed) or "nessuna"
                file.write(
                    f"# {item.original_id} | richieste: {requested} | rilevate: {detected} "
                    f"| non riconosciute: {failed} | {status}\n"
                )
                file.write(f"{item.obfuscated}\n\n")
            for payload_id in result.skipped_payloads:
                file.write(f"# {payload_id} | SALTATO: {result.failure_reasons.get(payload_id, 'motivo non disponibile')}\n\n")
        return output_path
