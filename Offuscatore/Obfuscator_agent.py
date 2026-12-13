"""Agente Offuscatore con feedback correttivo specifico per singolo payload.

Le trasformazioni sono richieste a un LLM, una tecnica per chiamata.
La validazione locale controlla forma HTML e indicatori delle tecniche; non
certifica equivalenza semantica, esecuzione nel browser o superamento di filtri.

Politica di scarto (configurabile):
- se una tecnica richiesta non viene applicata (failed_final non vuoto),
  il payload viene scartato e finisce in skipped_payloads;
- se la variante e' quasi identica a una gia' esportata, viene scartata.
Cosi' il report non mostra mai varianti "parziali" o duplicati mascherati.
"""

from __future__ import annotations

import html
import json
import logging
import random
import re
import time
from collections import Counter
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
from Generatore.sql_validator import SQLiValidator
from Offuscatore.Xss_obfuscation_lib import (
    _cmd_decode,
    _cmd_norm,
    _detect_techniques,
    _deterministic_cmd_fallback,
    _deterministic_sqli_fallback,
    _deterministic_xss_fallback,
    _extract_obfuscated_value,
    _technique_feedback,
    _validate_payload_shape,
)

logger = logging.getLogger(__name__)


@dataclass
class ObfuscatorAgentConfig:
    ollama_host: str = "http://localhost:11434"
    model: str = "llama3.2"
    temperature: float = 0.4
    top_p: float = 0.9
    max_retries: int = 5          # tentativi per singola tecnica
    retry_backoff_seconds: float = 0.3
    request_timeout_seconds: int = 60
    output_dir: str = "output/obfuscated_payloads"
    save_json: bool = False
    retry_on_technique_mismatch: bool = True

    # --- Politica di scarto delle varianti ---
    # Se True, un payload la cui variante NON soddisfa TUTTE le tecniche
    # richieste viene scartato (skipped_payloads) invece di essere esportato
    # come "PARZIALE". Default False: meglio esportare una variante con ALMENO
    # una tecnica riuscita (es. solo case-mixing, se encoding non e' andato a
    # buon fine) piuttosto che buttare via l'intero payload — l'obiettivo e'
    # che ogni payload generato finisca con una qualche variante offuscata.
    skip_partial_variants: bool = False
    # Se True, un payload la cui variante e' troppo simile a una gia'
    # esportata viene scartato come near-duplicate.
    skip_near_duplicate_variants: bool = True
    # Soglia 0..1 per il confronto di similarita' tra varianti.
    variant_similarity_threshold: float = 0.85
    # Cicli esterni per riprovare, con il feedback degli errori, i passaggi mancanti.
    max_sequence_repair_cycles: int = 2

    def __post_init__(self) -> None:
        if self.max_retries < 1:
            raise ValueError("max_retries deve essere almeno 1")
        if self.max_sequence_repair_cycles < 0:
            raise ValueError("max_sequence_repair_cycles deve essere >= 0")
        if not 0.0 <= self.variant_similarity_threshold <= 1.0:
            raise ValueError("variant_similarity_threshold deve essere in [0, 1]")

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

    # ------------------------------------------------------------------
    # Confronto tra varianti: serve a evitare che due payload diversi
    # producano la stessa variante offuscata (o quasi). Usa token + len,
    # stessa forma del near-duplicate check del Generatore.
    # ------------------------------------------------------------------
    @staticmethod
    def _variant_similarity(a: str, b: str) -> float:
        na = re.sub(r"\s+", " ", a.strip().casefold())
        nb = re.sub(r"\s+", " ", b.strip().casefold())
        if not na or not nb:
            return 0.0
        ta = set(re.findall(r"[a-z0-9_]+|[^\sa-z0-9_]", na))
        tb = set(re.findall(r"[a-z0-9_]+|[^\sa-z0-9_]", nb))
        if not ta or not tb:
            return 0.0
        jacc = len(ta & tb) / len(ta | tb)
        len_ratio = min(len(na), len(nb)) / max(len(na), len(nb))
        return 0.5 * jacc + 0.5 * len_ratio

    def _find_near_duplicate_variant(
        self,
        current_text: str,
        existing_items: list[ObfuscatedPayload],
        dbms: str = "unknown",
        vuln_type: str = "xss",
    ) -> Optional[str]:
        """Restituisce l'ID della variante gia' esportata troppo simile, o None.

        Il confronto e' limitato allo STESSO profilo DBMS: lo stesso payload
        canonico (es. ' AND '1'='1) testato su MySQL e su SQLite non e' un
        duplicato mascherato, perche' il report li presenta come profili
        distinti. Deduplicare tra DBMS diversi svuotava i profili successivi
        (es. SQLite restava senza varianti perche' identiche a quelle MySQL).

        Per command injection il confronto avviene sulla forma DE-OFFUSCATA: dopo
        cmd-encoding comandi diversi (es. ';id' e ';pwd') producono lo stesso
        scaffold 'echo <b64>|base64 -d|sh' e sembrerebbero duplicati pur essendo
        test distinti. Confrontare il comando decodificato evita questo falso
        positivo.
        """
        is_cmd = vuln_type.strip().lower() in {"cmd_injection", "command-injection", "command_injection"}
        current_cmp = _cmd_norm(_cmd_decode(current_text)) if is_cmd else current_text
        for existing in existing_items:
            if existing.dbms != dbms:
                continue
            existing_cmp = _cmd_norm(_cmd_decode(existing.obfuscated)) if is_cmd else existing.obfuscated
            if self._variant_similarity(current_cmp, existing_cmp) >= self.config.variant_similarity_threshold:
                return existing.original_id
        return None

    def obfuscate(
        self,
        generation_result: GenerationResult,
        technique_hint: Optional[str] = None,
        prior_failures: Optional[list[str]] = None,
    ) -> ObfuscationResult:
        """Applica una tecnica; puo' ricevere gli errori dei cicli precedenti."""
        if len(generation_result.payloads) != 1:
            raise ValueError("obfuscate() richiede un solo payload; usare obfuscate_each() per un lotto")

        requested = self._parse_technique_hint(technique_hint)
        if len(requested) != 1:
            raise ValueError("obfuscate() richiede esattamente una tecnica per chiamata")

        payload = generation_result.payloads[0]
        technique = requested[0]
        vuln_type = generation_result.vuln_type

        self._last_raw_output = ""

        if vuln_type.strip().lower() in {"sqli", "sql-injection", "sql_injection"}:
            # SQLi: motore deterministico (non LLM). Le tecniche sono
            # trasformazioni lessicali ben definite (case-mixing delle keyword,
            # commenti inline /**/, whitespace alternativo, percent-encoding) e
            # il prompt dell'LLM e' tarato sull'XSS: affidarle a un LLM
            # produrrebbe SQL non valido. _deterministic_sqli_fallback applica
            # la tecnica, la valida col SQLiValidator (sulla forma decodificata)
            # e conferma il rilevamento; se non e' applicabile al payload
            # corrente ritorna None e la tecnica viene segnalata come fallita.
            sqli_variant = _deterministic_sqli_fallback(
                payload.raw, technique, payload.dbms, payload.context_hint
            )
            if sqli_variant is None:
                raise RuntimeError(
                    f"Tecnica {technique!r} non applicabile al payload SQLi {payload.id} "
                    "(variante non valida per il SQLiValidator o tecnica non rilevata)."
                )
            detected = _detect_techniques(payload.raw, sqli_variant, vuln_type)
            logger.info(
                "Trasformazione SQLi deterministica applicata: payload=%s tecnica=%s",
                payload.id, technique,
            )
            return ObfuscationResult(
                vuln_type=vuln_type,
                items=[ObfuscatedPayload(
                    original_id=payload.id,
                    obfuscated=sqli_variant,
                    original_raw=payload.raw,
                    technique=technique,
                    technique_plausibile=True,
                    techniques_requested=[technique],
                    techniques_detected=detected,
                    techniques_failed=[],
                    transformation_source="trasformazione deterministica sqli",
                    dbms=payload.dbms,
                )],
                model=self.config.model,
                temperature=self.config.temperature,
                raw_model_output="",
            )

        if vuln_type.strip().lower() in {"cmd_injection", "command-injection", "command_injection"}:
            # Command injection: motore deterministico (non LLM), stessa logica di
            # SQLi. Le tecniche shell (${IFS}, apici vuoti, backslash, base64) sono
            # trasformazioni lessicali annullate dalla shell; _deterministic_cmd_fallback
            # le applica, valida sulla forma de-offuscata e conferma il rilevamento.
            cmd_variant = _deterministic_cmd_fallback(payload.raw, technique)
            if cmd_variant is None:
                raise RuntimeError(
                    f"Tecnica {technique!r} non applicabile al payload cmd injection {payload.id} "
                    "(variante non valida o tecnica non rilevata)."
                )
            detected = _detect_techniques(payload.raw, cmd_variant, vuln_type)
            logger.info(
                "Trasformazione cmd injection deterministica applicata: payload=%s tecnica=%s",
                payload.id, technique,
            )
            return ObfuscationResult(
                vuln_type=vuln_type,
                items=[ObfuscatedPayload(
                    original_id=payload.id,
                    obfuscated=cmd_variant,
                    original_raw=payload.raw,
                    technique=technique,
                    technique_plausibile=True,
                    techniques_requested=[technique],
                    techniques_detected=detected,
                    techniques_failed=[],
                    transformation_source="trasformazione deterministica cmd injection",
                    dbms=payload.dbms,
                )],
                model=self.config.model,
                temperature=self.config.temperature,
                raw_model_output="",
            )

        if vuln_type.strip().lower() == "xss":
            # XSS: percorso DETERMINISTICO PRIMA dell'LLM. La trasformazione
            # deterministica (case-mixing, encoding, concatenation, template-literal)
            # e' meccanica, istantanea e gia' validata: quando riesce evitiamo
            # decine di chiamate LLM che fallirebbero comunque e poi ricadrebbero
            # qui. L'LLM resta come RISERVA: se il deterministico non e'
            # applicabile al payload corrente (ritorna None), si prosegue sotto
            # con i tentativi del modello.
            xss_fast = _deterministic_xss_fallback(payload.raw, technique)
            if xss_fast is not None:
                detected = _detect_techniques(payload.raw, xss_fast, vuln_type)
                logger.info(
                    "Trasformazione XSS deterministica applicata (percorso rapido): payload=%s tecnica=%s",
                    payload.id, technique,
                )
                return ObfuscationResult(
                    vuln_type=vuln_type,
                    items=[ObfuscatedPayload(
                        original_id=payload.id,
                        obfuscated=xss_fast,
                        original_raw=payload.raw,
                        technique=technique,
                        technique_plausibile=True,
                        techniques_requested=[technique],
                        techniques_detected=detected,
                        techniques_failed=[],
                        transformation_source="trasformazione deterministica xss",
                        dbms=payload.dbms,
                    )],
                    model=self.config.model,
                    temperature=self.config.temperature,
                    raw_model_output="",
                )

        messages = [dict(message) for message in self.prompt_builder(generation_result.payloads, technique)]
        if prior_failures:
            previous_error_text = "\n".join(
                f"- {str(error)[-1200:]}" for error in prior_failures[-2:]
            )
            messages.append({
                "role": "user",
                "content": (
                    "CICLO DI RIPARAZIONE DELL'OFFUSCAMENTO: questa tecnica e' gia' stata "
                    "tentata nella sequenza precedente ma il controllo non l'ha riconosciuta.\n"
                    f"Errori dei tentativi precedenti:\n{previous_error_text}\n\n"
                    "Riparti dal valore corrente indicato nel messaggio iniziale, correggi "
                    "gli errori specifici e applica esclusivamente la tecnica assegnata. "
                    "Non ripetere un output gia' respinto."
                ),
            })
        last_error: Optional[Exception] = None
        attempt_errors: list[str] = []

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
                attempt_errors.append(f"tentativo {attempt}: {type(exc).__name__}: {exc}")
                previous_output = _extract_obfuscated_value(raw_output, payload.id) if raw_output else "(nessuna risposta ricevuta)"
                detected_now = _detect_techniques(payload.raw, previous_output, vuln_type) if raw_output else []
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
                attempt_errors.append(f"tentativo {attempt}: {type(exc).__name__}: {exc}")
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

        if vuln_type.strip().lower() == "xss":
            fallback = _deterministic_xss_fallback(payload.raw, technique)
            if fallback is not None:
                detected = _detect_techniques(payload.raw, fallback, vuln_type)
                logger.info(
                    "Fallback locale applicato: payload=%s tecnica=%s",
                    payload.id,
                    technique,
                )
                return ObfuscationResult(
                    vuln_type=vuln_type,
                    items=[ObfuscatedPayload(
                        original_id=payload.id,
                        obfuscated=fallback,
                        original_raw=payload.raw,
                        technique=technique,
                        technique_plausibile=True,
                        techniques_requested=[technique],
                        techniques_detected=detected,
                        techniques_failed=[],
                        transformation_source="fallback deterministico",
                        dbms=payload.dbms,
                    )],
                    model=self.config.model,
                    temperature=self.config.temperature,
                    raw_model_output=self._last_raw_output,
                )

        details = " | ".join(attempt_errors) or "nessun dettaglio disponibile"
        raise RuntimeError(
            f"Tecnica {technique!r} non applicata dopo {self.config.max_retries} tentativi "
            f"per payload={payload.id}. Dettagli: {details}"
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

        vuln_type = generation_result.vuln_type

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
                    vuln_type=vuln_type,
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
                if vuln_type.strip().lower() in {"sqli", "sql-injection", "sql_injection"}:
                    failure_reasons[payload.id] = (
                        "offuscamento SQLi non eseguito: questa build non applica "
                        "trasformazioni testuali di elusione dei filtri"
                    )
                else:
                    failure_reasons[payload.id] = "nessuna tecnica candidata/applicabile assegnata"
                logger.warning("Payload %s saltato: %s", payload.id, failure_reasons[payload.id])
                continue

            sequence = [name for name in TECHNIQUE_APPLICATION_ORDER if name in requested]
            current_text = payload.raw
            step_errors: dict[str, list[str]] = {}
            transformation_sources: list[str] = []

            logger.info(
                "Piano offuscamento payload=%s tecniche=%s (sequenziale, max cicli riparazione=%d)",
                payload.id,
                sequence,
                self.config.max_sequence_repair_cycles,
            )

            def apply_step(technique: str, cycle_label: str) -> bool:
                """Esegue una tecnica sul risultato corrente senza perdere il testo valido."""
                nonlocal current_text
                current_candidate = PayloadCandidate(
                    id=payload.id,
                    raw=current_text,
                    technique_hint=payload.technique_hint,
                    dbms=payload.dbms,
                    context_hint=payload.context_hint,
                )
                single_result = GenerationResult(
                    vuln_type=vuln_type,
                    context=generation_result.context,
                    payloads=[current_candidate],
                    model=generation_result.model,
                    temperature=generation_result.temperature,
                    dbms=payload.dbms,
                )
                try:
                    step_result = self.obfuscate(
                        single_result,
                        technique_hint=technique,
                        prior_failures=step_errors.get(technique),
                    )
                    if not step_result.items:
                        raise RuntimeError("l'Offuscatore non ha restituito una variante")
                    updated_text = step_result.items[0].obfuscated
                    if not isinstance(updated_text, str) or not updated_text.strip():
                        raise RuntimeError("la variante restituita e' vuota o non testuale")
                    if updated_text.strip() == current_text.strip():
                        raise RuntimeError("il passaggio non ha modificato il valore corrente")

                    current_text = updated_text
                    source = step_result.items[0].transformation_source
                    if source and source not in transformation_sources:
                        transformation_sources.append(source)
                    if step_result.raw_model_output:
                        raw_outputs.append(step_result.raw_model_output)
                    logger.info(
                        "Passaggio completato: payload=%s tecnica=%s ciclo=%s",
                        payload.id,
                        technique,
                        cycle_label,
                    )
                    return True
                except RuntimeError as exc:
                    failure_detail = f"{cycle_label}: {exc}"
                    if self._last_raw_output:
                        failure_detail += (
                            "\nUltimo output respinto (non riproporlo): "
                            + self._last_raw_output[:700]
                        )
                        raw_outputs.append(self._last_raw_output)
                    step_errors.setdefault(technique, []).append(failure_detail)
                    logger.warning(
                        "Passaggio non applicato: payload=%s tecnica=%s ciclo=%s motivo=%s",
                        payload.id,
                        technique,
                        cycle_label,
                        exc,
                    )
                    return False

            # Primo ciclo: applica il piano nell'ordine stabilito.
            for technique in sequence:
                apply_step(technique, "iniziale")

            # Cicli di recupero: riprovano soltanto le tecniche che mancano
            # ancora nel risultato cumulativo, senza ricominciare da zero.
            for repair_cycle in range(1, self.config.max_sequence_repair_cycles + 1):
                detected_now = _detect_techniques(payload.raw, current_text, vuln_type)
                missing_now = [name for name in sequence if name not in detected_now]
                if not missing_now:
                    break

                logger.warning(
                    "Avvio ciclo di riparazione %d/%d per payload=%s; tecniche mancanti=%s",
                    repair_cycle,
                    self.config.max_sequence_repair_cycles,
                    payload.id,
                    missing_now,
                )
                for technique in sequence:
                    if technique in missing_now:
                        apply_step(technique, f"riparazione-{repair_cycle}")

            detected_final = _detect_techniques(payload.raw, current_text, vuln_type)
            failed_final = [name for name in requested if name not in detected_final]
            failed_details = [
                f"{technique}: " + " | ".join(step_errors.get(technique, []))
                for technique in failed_final
                if step_errors.get(technique)
            ]

            # Verifica finale cumulativa: i singoli passaggi validati non devono
            # produrre una composizione malformata quando vengono concatenati.
            try:
                _validate_payload_shape(
                    current_text,
                    payload.raw,
                    vuln_type,
                    dbms=payload.dbms,
                    context_hint=payload.context_hint,
                )
            except ValueError as exc:
                skipped_payloads.append(payload.id)
                failure_reasons[payload.id] = (
                    f"validazione finale della sequenza fallita dopo "
                    f"{self.config.max_sequence_repair_cycles} cicli di riparazione: {exc}"
                )
                logger.warning("Payload %s scartato dopo la validazione finale: %s", payload.id, exc)
                continue

            # ULTIMA RISORSA: se nessuna tecnica pianificata ha prodotto nulla,
            # prova una trasformazione deterministica diretta sul payload
            # originale con QUALUNQUE tecnica disponibile (non solo quelle
            # pianificate per questo payload), prima di arrenderti del tutto.
            # L'obiettivo e' che ogni payload generato finisca con ALMENO una
            # variante offuscata. Funziona solo se il markup e' comunque
            # valido: un payload strutturalmente rotto (es. attributi
            # separati da virgole, attributi con sintassi CSS malformata)
            # non puo' essere "aggiustato" qui, perche' ogni tecnica richiede
            # comunque un markup HTML valido a monte — in quel caso il
            # problema va risolto nel Generatore, non nell'Offuscatore.
            if current_text.strip() == payload.raw.strip() and vuln_type.strip().lower() == "xss":
                for last_resort_technique in TECHNIQUE_APPLICATION_ORDER:
                    candidate = _deterministic_xss_fallback(payload.raw, last_resort_technique)
                    if not candidate:
                        continue
                    try:
                        _validate_payload_shape(candidate, payload.raw, vuln_type)
                    except ValueError:
                        continue
                    current_text = candidate
                    detected_final = _detect_techniques(payload.raw, current_text, vuln_type)
                    failed_final = [name for name in requested if name not in detected_final]
                    transformation_sources.append("fallback deterministico (ultima risorsa)")
                    logger.info(
                        "Payload %s: nessuna tecnica pianificata riuscita, applicata come "
                        "ultima risorsa la tecnica %s",
                        payload.id,
                        last_resort_technique,
                    )
                    break

            # Se il testo non e' cambiato per niente nemmeno con l'ultima
            # risorsa, e' inutile esportarlo: il markup e' probabilmente
            # strutturalmente non valido (problema a monte, nel Generatore).
            if current_text.strip() == payload.raw.strip():
                skipped_payloads.append(payload.id)
                failure_reasons[payload.id] = (
                    "nessuna trasformazione riuscita (nemmeno con il tentativo di riserva); "
                    "probabile markup HTML non valido prodotto dal Generatore. "
                    "Tecniche non rilevate: "
                    + (", ".join(failed_final) if failed_final else ", ".join(requested))
                    + (". Dettagli: " + " || ".join(failed_details) if failed_details else "")
                )
                logger.warning("Payload %s non esportato: %s", payload.id, failure_reasons[payload.id])
                continue

            # POLITICA: se una tecnica richiesta non e' stata applicata,
            # scarta il payload intero invece di esportarlo come "parziale".
            if failed_final and self.config.skip_partial_variants:
                skipped_payloads.append(payload.id)
                failure_reasons[payload.id] = (
                    "nessuna variante valida: tecniche richieste non applicate "
                    + ", ".join(failed_final)
                    + (". Dettagli: " + " || ".join(failed_details) if failed_details else "")
                )
                logger.warning(
                    "Payload %s scartato (variante parziale): %s",
                    payload.id, failure_reasons[payload.id],
                )
                continue

            # POLITICA: se la variante e' troppo simile a una gia' esportata,
            # scarta per evitare duplicati mascherati.
            if self.config.skip_near_duplicate_variants:
                near_dup_of = self._find_near_duplicate_variant(current_text, all_items, payload.dbms, vuln_type)
                if near_dup_of:
                    skipped_payloads.append(payload.id)
                    failure_reasons[payload.id] = (
                        f"variante troppo simile a {near_dup_of} "
                        f"(soglia {self.config.variant_similarity_threshold:.2f}); "
                        "scartata per non esportare duplicati."
                    )
                    logger.warning(
                        "Payload %s scartato (near-duplicate di %s)",
                        payload.id, near_dup_of,
                    )
                    continue

            all_items.append(
                ObfuscatedPayload(
                    original_id=payload.id,
                    obfuscated=current_text,
                    original_raw=payload.raw,
                    technique=" + ".join(detected_final),
                    technique_plausibile=not failed_final,
                    techniques_requested=requested,
                    techniques_detected=detected_final,
                    techniques_failed=failed_final,
                    transformation_source=" + ".join(transformation_sources) or "llm",
                    dbms=payload.dbms,
                )
            )
            if failed_final:
                failure_reasons[payload.id] = (
                    "passaggi ancora non riusciti dopo i cicli di riparazione: "
                    + ", ".join(failed_final)
                    + (". Dettagli: " + " || ".join(failed_details) if failed_details else "")
                )

        result = ObfuscationResult(
            vuln_type=vuln_type,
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
        _validate_payload_shape(
            obfuscated_text,
            original_payload.raw,
            generation_result.vuln_type,
            dbms=original_payload.dbms,
            context_hint=original_payload.context_hint,
        )

        requested = requested_techniques or []
        detected = _detect_techniques(original_payload.raw, obfuscated_text, generation_result.vuln_type)
        failed = [name for name in requested if name not in detected]
        plausible: Optional[bool] = all(name in detected for name in requested) if requested else None

        return ObfuscationResult(
            vuln_type=generation_result.vuln_type,
            items=[
                ObfuscatedPayload(
                    original_id=valid_id,
                    obfuscated=obfuscated_text,
                    original_raw=original_payload.raw,
                    technique=" + ".join(detected),
                    technique_plausibile=plausible,
                    techniques_requested=list(requested),
                    techniques_detected=detected,
                    techniques_failed=failed,
                    dbms=original_payload.dbms,
                )
            ],
            model=self.config.model,
            temperature=self.config.temperature,
            raw_model_output=raw_output,
        )

    def _persist(self, result: ObfuscationResult) -> None:
        # Nome FISSO per tipo di vulnerabilita' (non un suffisso casuale):
        # ogni nuova esecuzione sovrascrive il file precedente dello stesso
        # tipo, invece di accumularne uno nuovo a ogni run.
        filename = f"{result.vuln_type}_obfuscated.json"
        path = Path(self.config.output_dir) / filename
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8") as file:
            json.dump(result.to_dict(), file, ensure_ascii=False, indent=2)
        logger.info("Risultato salvato (sovrascritto) in %s (%d varianti)", path, len(result.items))

    def export_to_txt(
        self,
        result: ObfuscationResult,
        path: Optional[str] = None,
        generation_result: Optional[GenerationResult] = None,
    ) -> Path:
        """Esporta un riepilogo con, per ogni voce, SIA l'originale SIA la
        variante offuscata: cosi' il file e' utilizzabile per i test anche
        quando una tecnica non e' stata applicata del tutto.

        Nome FISSO (non un suffisso casuale): ogni nuova esecuzione
        sovrascrive il file precedente dello stesso tipo di vulnerabilita'.
        `generation_result`, se passato, permette di scrivere anche il
        payload originale dei payload SALTATI (per cui nessuna variante e'
        stata ottenuta), cosi' restano comunque disponibili per i test.
        """
        if path is None:
            output_path = Path(self.config.output_dir) / f"{result.vuln_type}_obfuscated.txt"
        else:
            output_path = Path(path)
        output_path.parent.mkdir(parents=True, exist_ok=True)

        raw_by_id: dict[str, str] = {}
        if generation_result is not None:
            raw_by_id = {payload.id: payload.raw for payload in generation_result.payloads}

        with output_path.open("w", encoding="utf-8") as file:
            for item in result.items:
                status = "OK" if item.technique_plausibile is True else "PARZIALE"
                requested = ", ".join(item.techniques_requested) or "n/d"
                detected = ", ".join(item.techniques_detected) or "nessuna rilevata"
                failed = ", ".join(item.techniques_failed) or "nessuna"
                file.write(
                    f"# {item.original_id} | richieste: {requested} | rilevate: {detected} "
                    f"| non riconosciute: {failed} | {status}\n"
                )
                original_text = item.original_raw or raw_by_id.get(item.original_id, "")
                if original_text:
                    file.write(f"ORIGINALE: {original_text}\n")
                file.write(f"OFFUSCATO: {item.obfuscated}\n\n")
            for payload_id in result.skipped_payloads:
                file.write(
                    f"# {payload_id} | SALTATO: "
                    f"{result.failure_reasons.get(payload_id, 'motivo non disponibile')}\n"
                )
                original_text = raw_by_id.get(payload_id, "")
                if original_text:
                    file.write(
                        f"ORIGINALE (nessuna variante offuscata; usa questo per i test): "
                        f"{original_text}\n\n"
                    )
                else:
                    file.write("\n")
        logger.info(
            "Payload esportati (sovrascritti) in %s (%d varianti, %d saltati)",
            output_path, len(result.items), len(result.skipped_payloads),
        )
        return output_path