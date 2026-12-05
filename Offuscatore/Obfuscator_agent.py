"""Agente Offuscatore con trasformazioni sequenziali e retry correttivi.

Ogni tecnica pianificata viene richiesta in una chiamata LLM distinta. I
successi parziali vengono conservati; i fallimenti sono registrati nel risultato.
I controlli sono euristici: non dimostrano l'esecuzione o l'equivalenza semantica.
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

from Models import (
    GenerationResult,
    ObfuscatedPayload,
    ObfuscationResult,
    PayloadCandidate,
)
from techinique_planner import (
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
    max_retries: int = 3
    retry_backoff_seconds: float = 2.0
    request_timeout_seconds: int = 120
    output_dir: str = "output/obfuscated_payloads"
    save_json: bool = False
    retry_on_technique_mismatch: bool = True


# -------------------------- normalizzazione e validazione ------------------


def _parse_technique_hint(technique_hint: Optional[str]) -> list[str]:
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


def _decode_common_encodings(value: str) -> str:
    """Decodifica un numero limitato di livelli solo per il confronto euristico."""
    previous = value
    for _ in range(2):
        current = unquote(html.unescape(previous))
        if current == previous:
            break
        previous = current
    return previous


def _detect_techniques(original: str, transformed: str) -> list[str]:
    """Rileva indicatori superficiali delle tecniche, non la loro semantica."""
    detected: set[str] = set()

    encoded_pattern = re.compile(
        r"(?:&#(?:x[0-9a-f]+|[0-9]+);|&(?:lt|gt|quot|apos);|%[0-9a-f]{2}|\\u[0-9a-f]{4})",
        re.IGNORECASE,
    )
    if len(encoded_pattern.findall(transformed)) > len(encoded_pattern.findall(original)):
        detected.add("encoding")

    if transformed.count("`") > original.count("`"):
        detected.add("template-literal")

    if transformed.count("+") > original.count("+"):
        detected.add("concatenation")

    event_attr = re.compile(r"\bon[a-z][a-z0-9_-]*\s*=", re.IGNORECASE)
    original_attrs = {match.group(0).lower() for match in event_attr.finditer(original)}
    transformed_attrs = {match.group(0).lower() for match in event_attr.finditer(transformed)}

    tag_pattern = re.compile(r"<\s*([a-z][a-z0-9:-]*)\b", re.IGNORECASE)
    original_tags = {match.group(1).lower() for match in tag_pattern.finditer(original)}
    transformed_tags = {match.group(1).lower() for match in tag_pattern.finditer(transformed)}
    introduced_non_script_tag = any(
        tag != "script" for tag in transformed_tags - original_tags
    )
    if transformed_attrs and (
        transformed_attrs - original_attrs
        or introduced_non_script_tag
        or ("script" in original_tags and "script" not in transformed_tags)
    ):
        detected.add("attribute-usage")

    # Il confronto ignora prima le differenze di encoding, poi cerca cambi di
    # maiuscole/minuscole nelle parti di testo rimaste allineabili.
    decoded_original = _decode_common_encodings(original)
    decoded_transformed = _decode_common_encodings(transformed)
    matcher = difflib.SequenceMatcher(
        a=decoded_original.lower(),
        b=decoded_transformed.lower(),
        autojunk=False,
    )
    for block in matcher.get_matching_blocks():
        changed = False
        for offset in range(block.size):
            left = decoded_original[block.a + offset]
            right = decoded_transformed[block.b + offset]
            if left != right and left.lower() == right.lower() and left.isalpha():
                changed = True
                break
        if changed:
            detected.add("case-mixing")
            break

    return [name for name in TECHNIQUES if name in detected]


def _validate_payload_shape(payload: str, original: str, vuln_type: str) -> None:
    if not isinstance(payload, str) or not payload.strip():
        raise ValueError("Il payload restituito è vuoto o non testuale")
    if payload.strip() == original.strip():
        raise ValueError("Payload restituito senza trasformazioni")

    if vuln_type.lower() == "xss":
        decoded = _decode_common_encodings(payload)
        # Controllo euristico dei delimitatori, applicato solo se l'originale
        # conteneva markup HTML. Non è un parser HTML completo.
        if re.search(r"<\s*[a-z]", original, re.IGNORECASE):
            if decoded.count("<") != decoded.count(">"):
                raise ValueError("Delimitatori HTML non bilanciati: possibile output troncato")

    if payload.count('"') % 2 or payload.count("'") % 2:
        raise ValueError("Virgolette non bilanciate: possibile output troncato")


# ------------------------------- agente ------------------------------------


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
        messages: list[dict], raw_output: str, reason: str, technique: str
    ) -> list[dict]:
        corrected = [dict(message) for message in messages]
        if raw_output:
            corrected.append({"role": "assistant", "content": raw_output})
        corrected.append(
            {
                "role": "user",
                "content": (
                    f"La risposta precedente non ha superato la validazione: {reason}. "
                    f"La singola tecnica richiesta è {technique!r}. "
                    "Correggi il valore ricevuto applicando questa sola trasformazione, "
                    "senza modificare il significato previsto e senza cambiare l'ID. "
                    "Non dichiarare una tecnica se non è riconoscibile nell'output. "
                    "Se la tecnica non è applicabile, restituisci il valore invariato e "
                    "spiega il limite nel campo technique. Restituisci solo il JSON richiesto."
                ),
            }
        )
        return corrected

    def obfuscate(
        self,
        generation_result: GenerationResult,
        technique_hint: Optional[str] = None,
    ) -> ObfuscationResult:
        """Applica una singola tecnica a un singolo payload, con retry correttivi."""
        if len(generation_result.payloads) != 1:
            raise ValueError(
                "obfuscate() richiede esattamente un payload; usare obfuscate_each() per un lotto"
            )

        requested = _parse_technique_hint(technique_hint)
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
                    raise ValueError(
                        f"tecnica {technique!r} non riconosciuta; "
                        f"indicatori rilevati={item.techniques_detected}"
                    )

                if self.config.save_json:
                    self._persist(result)
                logger.info(
                    "Tecnica applicata: payload=%s tecnica=%s tentativo=%d",
                    payload.id,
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
                    payload.id,
                    technique,
                    exc,
                )
                if attempt < self.config.max_retries:
                    if self.config.retry_on_technique_mismatch:
                        messages = self._append_correction(messages, raw_output, str(exc), technique)
                    time.sleep(self.config.retry_backoff_seconds * attempt)

            except requests.RequestException as exc:
                last_error = exc
                logger.warning(
                    "Tentativo %d/%d fallito (errore Ollama) per payload=%s: %s",
                    attempt,
                    self.config.max_retries,
                    payload.id,
                    exc,
                )
                if attempt < self.config.max_retries:
                    time.sleep(self.config.retry_backoff_seconds * attempt)

        raise RuntimeError(
            f"Tecnica {technique!r} non applicata dopo {self.config.max_retries} tentativi "
            f"per payload={payload.id}"
        ) from last_error

    def obfuscate_each(
        self,
        generation_result: GenerationResult,
        technique_hint: Optional[str] = None,
        technique_plan: Optional[dict[str, list[str]]] = None,
        plan_seed: Optional[int] = None,
    ) -> ObfuscationResult:
        """Applica in sequenza le tecniche assegnate, conservando i successi parziali."""
        if not generation_result.payloads:
            raise ValueError("generation_result non contiene payload da offuscare")

        if technique_plan is None:
            if technique_hint:
                manual = _parse_technique_hint(technique_hint)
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
            requested_raw = technique_plan.get(payload.id, [])
            requested: list[str] = []
            for name in requested_raw:
                canonical = normalise_technique_name(name)
                if canonical not in requested:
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

            logger.info(
                "Piano offuscamento payload=%s tecniche=%s (sequenziale)",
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
                    current_text = step_result.items[0].obfuscated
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
            plausible = not failed_final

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

        return ObfuscationResult(
            vuln_type=generation_result.vuln_type,
            items=all_items,
            model=self.config.model,
            temperature=self.config.temperature,
            raw_model_output="\n---\n".join(raw_outputs),
            skipped_payloads=skipped_payloads,
            failure_reasons=failure_reasons,
        )

    def _call_ollama(self, messages: list[dict]) -> str:
        url = f"{self.config.ollama_host.rstrip('/')}/api/chat"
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
                    technique=" + ".join(detected) or str(item.get("technique", "")),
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
        """Esporta una copia sintetica; Orchestrator usa invece result_report.py."""
        output_path = Path(path) if path else Path("../output") / "risultato.txt"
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
        return output_path
