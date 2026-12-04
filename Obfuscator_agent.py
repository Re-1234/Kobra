"""Agente Offuscatore con trasformazioni sequenziali e retry correttivi.

Ogni tecnica pianificata viene richiesta in una chiamata distinta. Questo evita
che il modello debba realizzare una combinazione complessa tutta in una volta.
Le trasformazioni non riuscite vengono registrate, mentre quelle riuscite
vengono mantenute: un singolo fallimento non elimina l'intero payload.
"""

from __future__ import annotations

import difflib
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

from Models import GenerationResult, PayloadCandidate, ObfuscatedPayload, ObfuscationResult
from techinique_planner import TECHNIQUES, TECHNIQUE_APPLICATION_ORDER, build_technique_plan

logger = logging.getLogger(__name__)

_CARATTERI_FINALI_SOSPETTI = ("=", "-", ":", "&", "%")


def _canonical_technique(value: str) -> Optional[str]:
    text = value.strip().lower().replace("_", "-")
    if not text:
        return None
    if "case" in text or "maiusc" in text or "minusc" in text:
        return "case-mixing"
    if "attribut" in text or "attribute" in text:
        return "attribute-usage"
    if "encod" in text or "entity" in text or "unicode" in text:
        return "encoding"
    if "template" in text or "backtick" in text:
        return "template-literal"
    if "concaten" in text or "dinamic" in text or "dynamic" in text:
        return "concatenation"
    return None


def _parse_technique_hint(technique_hint: Optional[str]) -> list[str]:
    if not technique_hint:
        return []
    parts = re.split(r"\s*[;|]\s*", technique_hint)
    result: list[str] = []
    for part in parts:
        canonical = _canonical_technique(part)
        if canonical and canonical not in result:
            result.append(canonical)
    return result


def _decode_common_encodings(value: str) -> str:
    previous = value
    for _ in range(2):
        current = unquote(html.unescape(previous))
        if current == previous:
            break
        previous = current
    return previous


def _detect_techniques(original: str, transformed: str) -> list[str]:
    """Rileva indicatori testuali delle tecniche; non verifica la semantica."""
    detected: list[str] = []

    encoded_pattern = re.compile(
        r"(?:&#(?:x[0-9a-f]+|[0-9]+);|&(?:lt|gt|quot|apos);|%[0-9a-f]{2}|\\u[0-9a-f]{4})",
        re.IGNORECASE,
    )
    if len(encoded_pattern.findall(transformed)) > len(encoded_pattern.findall(original)):
        detected.append("encoding")

    if transformed.count("`") > original.count("`"):
        detected.append("template-literal")

    if transformed.count("+") > original.count("+"):
        detected.append("concatenation")

    event_attr = re.compile(r"\bon[a-z][a-z0-9_-]*\s*=", re.IGNORECASE)
    original_attrs = {m.group(0).lower() for m in event_attr.finditer(original)}
    transformed_attrs = {m.group(0).lower() for m in event_attr.finditer(transformed)}
    tag_pattern = re.compile(r"<\s*([a-z][a-z0-9:-]*)\b", re.IGNORECASE)
    original_tags = {m.group(1).lower() for m in tag_pattern.finditer(original)}
    transformed_tags = {m.group(1).lower() for m in tag_pattern.finditer(transformed)}
    introduced_non_script_tag = any(
        tag != "script" for tag in (transformed_tags - original_tags)
    )
    has_event_attribute = bool(transformed_attrs)
    if has_event_attribute and (
        (transformed_attrs - original_attrs)
        or introduced_non_script_tag
        or ("script" in original_tags and "script" not in transformed_tags)
    ):
        detected.append("attribute-usage")

    decoded_original = _decode_common_encodings(original)
    decoded_transformed = _decode_common_encodings(transformed)
    matcher = difflib.SequenceMatcher(
        a=decoded_original.lower(),
        b=decoded_transformed.lower(),
        autojunk=False,
    )
    case_changed = False
    for block in matcher.get_matching_blocks():
        for offset in range(block.size):
            a_char = decoded_original[block.a + offset]
            b_char = decoded_transformed[block.b + offset]
            if a_char != b_char and a_char.lower() == b_char.lower() and a_char.isalpha():
                case_changed = True
                break
        if case_changed:
            break
    if case_changed:
        detected.append("case-mixing")

    return [technique for technique in TECHNIQUES if technique in detected]


def _conta_aperture_chiusure_tag(testo: str) -> tuple[int, int]:
    testo_minuscolo = testo.lower()
    aperture = (
        testo.count("<")
        + testo_minuscolo.count("&lt;")
        + testo.count("&#60;")
        + testo_minuscolo.count("&#x3c;")
    )
    chiusure = (
        testo.count(">")
        + testo_minuscolo.count("&gt;")
        + testo.count("&#62;")
        + testo_minuscolo.count("&#x3e;")
    )
    return aperture, chiusure


def _validate_payload_shape(payload: str, original: str) -> None:
    if not isinstance(payload, str) or not payload.strip():
        raise ValueError("Il payload restituito e' vuoto o non testuale")
    if payload.strip() == original.strip():
        raise ValueError("Payload restituito senza trasformazioni")
    if "<" in original:
        openings, closings = _conta_aperture_chiusure_tag(payload)
        if openings != closings:
            raise ValueError("Tag HTML non bilanciati: probabile troncamento")
    if payload.count('"') % 2 or payload.count("'") % 2:
        raise ValueError("Virgolette non bilanciate: probabile troncamento")
    if payload.rstrip().endswith(_CARATTERI_FINALI_SOSPETTI):
        raise ValueError("Il payload termina con un carattere che suggerisce un troncamento")


@dataclass
class ObfuscatorAgentConfig:
    ollama_host: str = "http://localhost:11434"
    model: str = "llama3.2"
    temperature: float = 0.4
    top_p: float = 0.9
    max_retries: int = 3
    retry_backoff_seconds: float = 2.0
    request_timeout_seconds: int = 120
    output_dir: str = "output/obfuscated_payloads"
    save_json: bool = False
    retry_on_technique_mismatch: bool = True


class ObfuscatorAgent:
    def __init__(
        self,
        config: ObfuscatorAgentConfig,
        prompt_builder: Callable[[list[PayloadCandidate], Optional[str]], list[dict]],
    ):
        self.config = config
        self.prompt_builder = prompt_builder
        self._last_raw_output = ""
        Path(self.config.output_dir).mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _append_correction(
        messages: list[dict], raw_output: str, reason: str, technique: str
    ) -> list[dict]:
        corrected = list(messages)
        if raw_output:
            corrected.append({"role": "assistant", "content": raw_output})
        corrected.append(
            {
                "role": "user",
                "content": (
                    f"La risposta precedente non ha superato la validazione: {reason}. "
                    f"La tecnica richiesta per questa singola operazione e' {technique!r}. "
                    "Riprova applicando realmente questa trasformazione al valore ricevuto; "
                    "non limitarti a cambiare l'etichetta e non restituire il valore invariato. "
                    "Se la trasformazione non e' compatibile con il valore, dichiaralo nel campo "
                    "technique e non inventare una trasformazione. Restituisci esclusivamente "
                    "il JSON nel formato richiesto, mantenendo lo stesso original_id."
                ),
            }
        )
        return corrected

    def obfuscate(
        self,
        generation_result: GenerationResult,
        technique_hint: Optional[str] = None,
    ) -> ObfuscationResult:
        """Applica una singola tecnica e usa feedback correttivo sui retry."""
        if len(generation_result.payloads) != 1:
            raise ValueError(
                "obfuscate() richiede esattamente un payload: usare obfuscate_each() per un lotto"
            )

        requested = _parse_technique_hint(technique_hint)
        if len(requested) != 1:
            raise ValueError("obfuscate() richiede una sola tecnica per chiamata")
        technique = requested[0]
        messages = self.prompt_builder(generation_result.payloads, technique)
        last_error: Optional[Exception] = None

        for attempt in range(1, self.config.max_retries + 1):
            raw_output = ""
            try:
                raw_output = self._call_ollama(messages)
                self._last_raw_output = raw_output
                result = self._parse_output(raw_output, generation_result, requested)

                mismatches = [
                    item for item in result.items
                    if item.technique_plausibile is not True
                ]
                if mismatches:
                    details = "; ".join(
                        f"{item.original_id}: richiesta={item.techniques_requested}, "
                        f"indicatori={item.techniques_detected}"
                        for item in mismatches
                    )
                    raise ValueError(
                        "la tecnica richiesta non e' stata riconosciuta nell'output (" + details + ")"
                    )

                if self.config.save_json:
                    self._persist(result)
                logger.info(
                    "Tecnica applicata: payload=%s tecnica=%s tentativo=%d",
                    generation_result.payloads[0].id,
                    technique,
                    attempt,
                )
                return result

            except (ValueError, json.JSONDecodeError) as exc:
                last_error = exc
                logger.warning(
                    "Tentativo %d/%d fallito per payload=%s tecnica=%s: %s",
                    attempt,
                    self.config.max_retries,
                    generation_result.payloads[0].id,
                    technique,
                    exc,
                )
                if attempt < self.config.max_retries:
                    messages = self._append_correction(messages, raw_output, str(exc), technique)
                    time.sleep(self.config.retry_backoff_seconds * attempt)

            except requests.RequestException as exc:
                last_error = exc
                logger.warning(
                    "Tentativo %d/%d fallito (errore Ollama) per payload=%s: %s",
                    attempt,
                    self.config.max_retries,
                    generation_result.payloads[0].id,
                    exc,
                )
                if attempt < self.config.max_retries:
                    time.sleep(self.config.retry_backoff_seconds * attempt)

        raise RuntimeError(
            f"Tecnica {technique!r} non applicata dopo {self.config.max_retries} tentativi "
            f"per payload={generation_result.payloads[0].id}"
        ) from last_error

    def obfuscate_each(
        self,
        generation_result: GenerationResult,
        technique_hint: Optional[str] = None,
        technique_plan: Optional[dict[str, list[str]]] = None,
        plan_seed: Optional[int] = None,
    ) -> ObfuscationResult:
        """Applica in sequenza una tecnica per chiamata, mantenendo i successi parziali."""
        if not generation_result.payloads:
            raise ValueError("generation_result non contiene payload da offuscare")

        if technique_plan is None and technique_hint is None:
            technique_plan = build_technique_plan(generation_result.payloads, seed=plan_seed)
        elif technique_plan is None and technique_hint is not None:
            requested_manual = _parse_technique_hint(technique_hint)
            if not requested_manual:
                raise ValueError(f"technique_hint non riconosciuto: {technique_hint!r}")
            technique_plan = {
                payload.id: requested_manual for payload in generation_result.payloads
            }

        technique_plan = technique_plan or {}
        all_items: list[ObfuscatedPayload] = []
        raw_outputs: list[str] = []
        skipped_payloads: list[str] = []
        failure_reasons: dict[str, str] = {}

        for payload in generation_result.payloads:
            requested = technique_plan.get(payload.id, [])
            requested = [name for name in TECHNIQUES if name in requested]

            if not requested:
                skipped_payloads.append(payload.id)
                failure_reasons[payload.id] = "nessuna tecnica candidata/applicabile assegnata"
                logger.warning("Payload %s saltato: nessuna tecnica applicabile nel piano", payload.id)
                continue

            # Un solo passo per chiamata: riduce la complessita' del compito per
            # il modello. L'ordine e' fissato per rendere gli esperimenti coerenti.
            sequence = [name for name in TECHNIQUE_APPLICATION_ORDER if name in requested]
            current_text = payload.raw
            failed_steps: list[str] = []
            successful_steps: list[str] = []

            logger.info(
                "Piano offuscamento payload=%s tecniche=%s (applicazione sequenziale)",
                payload.id,
                sequence,
            )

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
                    step_item = step_result.items[0]
                    current_text = step_item.obfuscated
                    successful_steps.append(technique)
                    if step_result.raw_model_output:
                        raw_outputs.append(step_result.raw_model_output)
                except RuntimeError as exc:
                    failed_steps.append(technique)
                    if self._last_raw_output:
                        raw_outputs.append(self._last_raw_output)
                    logger.warning(
                        "Passo non applicato: payload=%s tecnica=%s motivo=%s",
                        payload.id,
                        technique,
                        exc,
                    )
                    # Non si elimina l'intero payload: si provano comunque
                    # le altre tecniche assegnate.

            if current_text.strip() == payload.raw.strip():
                skipped_payloads.append(payload.id)
                detail = (
                    "nessuna trasformazione riuscita; tecniche fallite: "
                    + (", ".join(failed_steps) if failed_steps else "nessuna")
                )
                failure_reasons[payload.id] = detail
                logger.warning("Payload %s non esportato: %s", payload.id, detail)
                continue

            # La verifica finale confronta l'output complessivo con l'originale.
            # Non si limita a sommare le etichette dei singoli passaggi.
            detected_final = _detect_techniques(payload.raw, current_text)
            failed_final = [name for name in requested if name not in detected_final]
            plausible = not failed_final

            if failed_final:
                logger.warning(
                    "Verifica finale payload=%s: richieste=%s, rilevate=%s, mancanti=%s",
                    payload.id,
                    requested,
                    detected_final,
                    failed_final,
                )

            all_items.append(
                ObfuscatedPayload(
                    original_id=payload.id,
                    obfuscated=current_text,
                    technique=" + ".join(detected_final),
                    technique_plausibile=plausible,
                    techniques_requested=requested,
                    techniques_detected=detected_final,
                    techniques_failed=failed_final,
                )
            )

            if failed_steps:
                failure_reasons[payload.id] = (
                    "passaggi non riusciti: " + ", ".join(failed_steps)
                )

        result = ObfuscationResult(
            vuln_type=generation_result.vuln_type,
            items=all_items,
            model=self.config.model,
            temperature=self.config.temperature,
            raw_model_output="\n---\n".join(raw_outputs),
            skipped_payloads=skipped_payloads,
            failure_reasons=failure_reasons,
        )
        return result

    def _call_ollama(self, messages: list[dict]) -> str:
        url = f"{self.config.ollama_host}/api/chat"
        body = {
            "model": self.config.model,
            "messages": messages,
            "stream": False,
            "format": "json",
            "options": {
                "temperature": self.config.temperature,
                "top_p": self.config.top_p,
            },
        }
        response = requests.post(url, json=body, timeout=self.config.request_timeout_seconds)
        response.raise_for_status()
        data = response.json()
        return data["message"]["content"]

    def _parse_output(
        self,
        raw_output: str,
        generation_result: GenerationResult,
        requested_techniques: Optional[list[str]] = None,
    ) -> ObfuscationResult:
        parsed = json.loads(raw_output)
        items_raw = parsed.get("obfuscated")
        if not isinstance(items_raw, list) or not items_raw:
            raise ValueError("Il campo 'obfuscated' manca o non e' una lista non vuota")

        if len(generation_result.payloads) != 1:
            raise ValueError("Il parser dell'offuscatore si aspetta un solo payload")

        original_payload = generation_result.payloads[0]
        valid_id = original_payload.id
        items: list[ObfuscatedPayload] = []
        seen_ids: set[str] = set()
        requested = requested_techniques or []

        for index, item in enumerate(items_raw):
            if not isinstance(item, dict) or "original_id" not in item or "obfuscated" not in item:
                raise ValueError(f"Formato elemento non riconosciuto all'indice {index}: {item!r}")

            original_id = str(item["original_id"])
            if original_id != valid_id:
                raise ValueError(
                    f"original_id={original_id!r} non corrisponde all'ID atteso {valid_id!r}"
                )
            if original_id in seen_ids:
                raise ValueError(f"original_id={original_id!r} compare piu' volte")
            seen_ids.add(original_id)

            obfuscated_text = item["obfuscated"]
            _validate_payload_shape(obfuscated_text, original_payload.raw)
            detected = _detect_techniques(original_payload.raw, obfuscated_text)

            technique_label = item.get("technique", "")
            if isinstance(technique_label, list):
                technique_label = " + ".join(str(value) for value in technique_label)
            if not isinstance(technique_label, str):
                technique_label = str(technique_label)

            plausible = all(name in detected for name in requested) if requested else None
            items.append(
                ObfuscatedPayload(
                    original_id=original_id,
                    obfuscated=obfuscated_text,
                    technique=" + ".join(detected) if detected else technique_label,
                    technique_plausibile=plausible,
                    techniques_requested=list(requested),
                    techniques_detected=detected,
                    techniques_failed=[name for name in requested if name not in detected],
                )
            )

        if seen_ids != {valid_id}:
            raise ValueError(f"Output incompleto: atteso ID {valid_id!r}, ricevuti {sorted(seen_ids)}")

        return ObfuscationResult(
            vuln_type=generation_result.vuln_type,
            items=items,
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
        if path is None:
            filename = f"{result.vuln_type}_obfuscated_{uuid.uuid4().hex[:8]}.txt"
            output_path = Path(self.config.output_dir) / filename
        else:
            output_path = Path(path)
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

        logger.info("Payload esportati in %s (%d voci)", output_path, len(result.items))
        return output_path
