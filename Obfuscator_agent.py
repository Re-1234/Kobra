"""Agente Offuscatore.

Riceve un payload alla volta, applica il sottoinsieme di tecniche assegnato
 dall'orchestratore e registra sia le tecniche richieste sia quelle riconosciute
dal validatore euristico.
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
from techinique_planner import TECHNIQUES, build_technique_plan

logger = logging.getLogger(__name__)

_CARATTERI_FINALI_SOSPETTI = ("=", "-", ":", "&", "%")


# Alias tollerati per mantenere compatibilita' con chiamate precedenti.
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
    """Normalizzazione limitata usata solo dall'euristica di confronto."""
    previous = value
    for _ in range(2):
        current = unquote(html.unescape(previous))
        if current == previous:
            break
        previous = current
    return previous


def _detect_techniques(original: str, transformed: str) -> list[str]:
    """Riconosce indicatori superficiali; non prova equivalenza o eseguibilita'."""
    detected: list[str] = []

    # Encoding: cerca una nuova rappresentazione codificata rispetto all'input.
    encoded_pattern = re.compile(
        r"(?:&#(?:x[0-9a-f]+|[0-9]+);|&(?:lt|gt|quot|apos);|%[0-9a-f]{2}|\\u[0-9a-f]{4})",
        re.IGNORECASE,
    )
    original_encoded = len(encoded_pattern.findall(original))
    transformed_encoded = len(encoded_pattern.findall(transformed))
    if transformed_encoded > original_encoded:
        detected.append("encoding")

    # Template literal: verifica l'introduzione di backtick.
    if transformed.count("`") > original.count("`"):
        detected.append("template-literal")

    # Concatenazione: verifica l'introduzione del carattere +.
    if transformed.count("+") > original.count("+"):
        detected.append("concatenation")

    # Attribute usage: individua nuovi attributi event-handler.
    event_attr = re.compile(r"\bon[a-z][a-z0-9_-]*\s*=", re.IGNORECASE)
    original_attrs = {m.group(0).lower() for m in event_attr.finditer(original)}
    transformed_attrs = {m.group(0).lower() for m in event_attr.finditer(transformed)}
    tag_pattern = re.compile(r"<\s*([a-z][a-z0-9:-]*)\b", re.IGNORECASE)
    original_tags = {m.group(1).lower() for m in tag_pattern.finditer(original)}
    transformed_tags = {m.group(1).lower() for m in tag_pattern.finditer(transformed)}
    introduced_non_script_tag = any(tag != "script" for tag in (transformed_tags - original_tags))
    has_event_attribute = bool(transformed_attrs)
    if has_event_attribute and (
        (transformed_attrs - original_attrs)
        or introduced_non_script_tag
        or ("script" in original_tags and "script" not in transformed_tags)
    ):
        detected.append("attribute-usage")

    # Case-mixing: allinea le parti testuali simili e cerca cambi di maiuscole.
    decoded_original = _decode_common_encodings(original)
    decoded_transformed = _decode_common_encodings(transformed)
    left = decoded_original.lower()
    right = decoded_transformed.lower()
    matcher = difflib.SequenceMatcher(a=left, b=right, autojunk=False)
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
        Path(self.config.output_dir).mkdir(parents=True, exist_ok=True)

    def obfuscate(
        self,
        generation_result: GenerationResult,
        technique_hint: Optional[str] = None,
    ) -> ObfuscationResult:
        if not generation_result.payloads:
            raise ValueError("generation_result non contiene payload da offuscare")

        requested = _parse_technique_hint(technique_hint)
        messages = self.prompt_builder(generation_result.payloads, technique_hint)
        last_error: Optional[Exception] = None

        for attempt in range(1, self.config.max_retries + 1):
            try:
                raw_output = self._call_ollama(messages)
                result = self._parse_output(raw_output, generation_result, requested)
                mismatches = [
                    item for item in result.items
                    if item.technique_plausibile is False
                ]
                if mismatches and self.config.retry_on_technique_mismatch and attempt < self.config.max_retries:
                    feedback = []
                    for item in mismatches:
                        feedback.append(
                            f"ID {item.original_id}: richieste={item.techniques_requested}; "
                            f"indicatori riconosciuti={item.techniques_detected}."
                        )
                    messages = messages + [
                        {"role": "assistant", "content": raw_output},
                        {
                            "role": "user",
                            "content": (
                                "La risposta precedente non mostra indicatori sufficienti per tutte "
                                "le tecniche assegnate. Correggi SOLO gli elementi indicati, "
                                "applica tutte le tecniche richieste che sono compatibili e restituisci "
                                "nuovamente l'intero JSON nel formato concordato. Non dichiarare una "
                                "tecnica se non e' presente. Dettagli: " + " ".join(feedback)
                            ),
                        },
                    ]
                    logger.warning(
                        "Tecniche non riconosciute per %s; riprovo con feedback (%d/%d)",
                        [item.original_id for item in mismatches], attempt, self.config.max_retries,
                    )
                    time.sleep(self.config.retry_backoff_seconds * attempt)
                    continue

                if self.config.save_json:
                    self._persist(result)
                logger.info(
                    "Offuscamento completato: vuln_type=%s, varianti=%d, tentativo=%d",
                    generation_result.vuln_type, len(result.items), attempt,
                )
                return result
            except (ValueError, json.JSONDecodeError) as exc:
                last_error = exc
                logger.warning(
                    "Tentativo %d/%d fallito (output non valido): %s",
                    attempt, self.config.max_retries, exc,
                )
                time.sleep(self.config.retry_backoff_seconds * attempt)
            except requests.RequestException as exc:
                last_error = exc
                logger.warning(
                    "Tentativo %d/%d fallito (errore Ollama): %s",
                    attempt, self.config.max_retries, exc,
                )
                time.sleep(self.config.retry_backoff_seconds * attempt)

        raise RuntimeError(
            f"Offuscamento fallito dopo {self.config.max_retries} tentativi "
            f"per vuln_type={generation_result.vuln_type!r}"
        ) from last_error

    def obfuscate_each(
        self,
        generation_result: GenerationResult,
        technique_hint: Optional[str] = None,
        technique_plan: Optional[dict[str, list[str]]] = None,
        plan_seed: Optional[int] = None,
    ) -> ObfuscationResult:
        """Elabora un payload per chiamata, assegnando un piano per-ID.

        Se non viene passato un piano e non e' specificato un hint manuale,
        genera automaticamente un piano con combinazioni da 1 a 5 tecniche.
        """
        if not generation_result.payloads:
            raise ValueError("generation_result non contiene payload da offuscare")

        if technique_plan is None and technique_hint is None:
            technique_plan = build_technique_plan(generation_result.payloads, seed=plan_seed)
        elif technique_plan is None and technique_hint is not None:
            requested = _parse_technique_hint(technique_hint)
            if not requested:
                raise ValueError(f"technique_hint non riconosciuto: {technique_hint!r}")
            technique_plan = {payload.id: requested for payload in generation_result.payloads}

        technique_plan = technique_plan or {}
        all_items: list[ObfuscatedPayload] = []
        raw_outputs: list[str] = []

        for payload in generation_result.payloads:
            requested = technique_plan.get(payload.id, [])
            if not requested and technique_hint:
                requested = _parse_technique_hint(technique_hint)
            specific_hint = ";".join(requested) if requested else technique_hint

            logger.info(
                "Piano offuscamento payload=%s tecniche=%s",
                payload.id, requested or ["non specificate"],
            )
            single_result = GenerationResult(
                vuln_type=generation_result.vuln_type,
                context=generation_result.context,
                payloads=[payload],
                model=generation_result.model,
                temperature=generation_result.temperature,
            )
            try:
                partial = self.obfuscate(single_result, technique_hint=specific_hint)
                all_items.extend(partial.items)
                raw_outputs.append(partial.raw_model_output)
            except RuntimeError as exc:
                logger.warning("Payload %s saltato dopo i retry: %s", payload.id, exc)

        return ObfuscationResult(
            vuln_type=generation_result.vuln_type,
            items=all_items,
            model=self.config.model,
            temperature=self.config.temperature,
            raw_model_output="\n---\n".join(raw_outputs),
        )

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

        valid_ids = {payload.id for payload in generation_result.payloads}
        original_by_id = {payload.id: payload.raw for payload in generation_result.payloads}
        items: list[ObfuscatedPayload] = []
        seen_ids: set[str] = set()
        requested = requested_techniques or []

        for index, item in enumerate(items_raw):
            if not isinstance(item, dict) or "original_id" not in item or "obfuscated" not in item:
                raise ValueError(f"Formato elemento non riconosciuto all'indice {index}: {item!r}")

            original_id = str(item["original_id"])
            if original_id not in valid_ids:
                raise ValueError(f"original_id={original_id!r} non corrisponde a un payload ricevuto")
            if original_id in seen_ids:
                raise ValueError(f"original_id={original_id!r} compare piu' volte")
            seen_ids.add(original_id)

            obfuscated_text = item["obfuscated"]
            if not isinstance(obfuscated_text, str) or not obfuscated_text.strip():
                raise ValueError(f"Payload offuscato vuoto o non testuale per {original_id}")
            original_text = original_by_id[original_id]
            if obfuscated_text.strip() == original_text.strip():
                raise ValueError(f"Payload {original_id} restituito senza trasformazioni")

            if "<" in original_text:
                openings, closings = _conta_aperture_chiusure_tag(obfuscated_text)
                if openings != closings:
                    raise ValueError(f"Tag HTML non bilanciati per {original_id}: probabile troncamento")
            if obfuscated_text.count('"') % 2 or obfuscated_text.count("'") % 2:
                raise ValueError(f"Virgolette non bilanciate per {original_id}")
            if obfuscated_text.rstrip().endswith(_CARATTERI_FINALI_SOSPETTI):
                raise ValueError(f"Possibile troncamento del payload {original_id}")

            detected = _detect_techniques(original_text, obfuscated_text)
            technique_label = item.get("technique", "")
            if isinstance(technique_label, list):
                technique_label = " + ".join(str(value) for value in technique_label)
            if not isinstance(technique_label, str):
                technique_label = str(technique_label)

            effective_requested = list(requested)
            plausible: Optional[bool]
            if effective_requested:
                plausible = all(name in detected for name in effective_requested)
            else:
                declared = _parse_technique_hint(technique_label)
                plausible = all(name in detected for name in declared) if declared else None

            if plausible is False:
                logger.warning(
                    "Tecniche richieste=%s, riconosciute=%s per payload=%s",
                    effective_requested, detected, original_id,
                )

            items.append(
                ObfuscatedPayload(
                    original_id=original_id,
                    obfuscated=obfuscated_text,
                    technique=" + ".join(effective_requested) if effective_requested else technique_label,
                    technique_plausibile=plausible,
                    techniques_requested=effective_requested,
                    techniques_detected=detected,
                )
            )

        missing = valid_ids - seen_ids
        if missing:
            raise ValueError(f"Mancano payload offuscati per gli ID: {sorted(missing)}")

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
                status = {
                    True: "indicatori coerenti",
                    False: "ATTENZIONE: una o piu' tecniche richieste non riconosciute",
                    None: "non verificabile",
                }[item.technique_plausibile]
                requested = ", ".join(item.techniques_requested) or "n/d"
                detected = ", ".join(item.techniques_detected) or "nessuna rilevata"
                file.write(f"# {item.original_id} | richieste: {requested} | rilevate: {detected} | {status}\n")
                file.write(f"# etichetta modello: {item.technique or 'n/d'}\n")
                file.write(f"{item.obfuscated}\n\n")

        logger.info("Payload esportati in %s (%d voci)", output_path, len(result.items))
        return output_path
