"""Agente Generatore con riparazione mirata dei candidati XSS, SQLi e cmd injection.

Sia per XSS che per SQLi (e cmd injection) si segue lo STESSO percorso
architetturale: il modello genera un batch, ogni candidato viene validato
singolarmente, e soltanto i candidati respinti vengono riproposti con lo stesso
ID e con il feedback specifico del validatore - i candidati gia' accettati non
vengono mai rigenerati.

Per contenere la lunghezza del file, la logica specifica di ciascun tipo di
vulnerabilita' e' stata estratta in tre mixin, uno per file:
  - generator_xss.py  -> XssRepairMixin
  - generator_sqli.py -> SqliRepairMixin
  - generator_cmd.py  -> CmdRepairMixin
GeneratorAgent li eredita tutti, quindi resta un'unica classe con la stessa
interfaccia pubblica di prima; qui restano la configurazione, il ciclo di
generazione, le chiamate a Ollama, il parsing e gli helper anti-duplicato
condivisi dai tre percorsi.

La validazione è statica: non dimostra l'esecuzione né la vulnerabilità reale.
"""

from __future__ import annotations

import json
import logging
import re
import random
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Optional

import requests

from Models import PayloadCandidate, GenerationResult
from Generatore.payload_validator import PayloadValidator
from Generatore.sql_validator import DBMS_PROFILES, SQLiValidator, normalize_dbms
from Generatore.Xss_generation_lib import (
    _normalize_for_duplicate_check,
    _similarity,
    _structural_fingerprint,
    _xss_batch_diversity_issues,
)

from Generatore.Generator_xss import XssRepairMixin
from Generatore.Generator_sqli import SqliRepairMixin, _SQLI_VULN_NAMES
from Generatore.Generator_cmd import CmdRepairMixin, _CMD_VULN_NAMES

logger = logging.getLogger(__name__)


@dataclass
class GeneratorAgentConfig:
    ollama_host: str = "http://localhost:11434"
    model: str = "llama3.2"
    temperature: float = 0.8
    top_p: float = 0.9
    # Retry per errori di rete, JSON o struttura del batch iniziale.
    max_retries: int = 4
    # Retry indipendenti per correggere ciascun candidato XSS/SQLi respinto.
    max_candidate_repair_attempts: int = 3
    retry_backoff_seconds: float = 0.3
    request_timeout_seconds: int = 120
    output_dir: str = "output/generated_payloads"
    save_json: bool = False
    validate_xss: bool = True
    expected_payload_count: Optional[int] = None

    # --- Diversita' dei payload (tutti con default retro-compatibile) ---
    # seed: None = Ollama randomizza ad ogni chiamata (default).
    seed: Optional[int] = None
    # Cambia il seed ad ogni retry/repair, derivandolo da (payload_id, attempt).
    vary_seed_per_attempt: bool = True
    # Soglia 0..1 per il near-duplicate check: oltre = quasi-copia e viene respinta.
    diversity_similarity_threshold: float = 0.85
    # Cronologia persistente XSS: evita di ripetere payload tra esecuzioni diverse.
    xss_history_enabled: bool = True
    xss_history_filename: str = "xss_generation_history.json"
    # Finestra scorrevole RIDOTTA (era 250). Con un modello locale piccolo
    # (llama3.2) che conosce poche strutture XSS comuni, una cronologia troppo
    # profonda esauriva le strutture "ammesse" e bloccava quasi ogni candidato
    # come "gia' visto", lasciando 2-3 payload per run invece di 5. Una finestra
    # breve fa invecchiare i payload vecchi: tornano riutilizzabili dopo un po',
    # mantenendo comunque varieta' tra run ravvicinate.
    xss_history_max_entries: int = 40
    xss_history_prompt_limit: int = 25
    # Re-seed dal report DISATTIVATO (era "output/risultato.txt"). Con il re-seed
    # attivo, svuotare la cronologia non aveva effetto: veniva subito re-importata
    # dai payload dell'ultimo report, perpetuando la saturazione.
    xss_history_seed_report: Optional[str] = None
    # Diversità per famiglia/tag primario: evita batch dominati da un solo elemento.
    xss_max_same_tag_per_batch: int = 1
    # Limite alla ricorrenza di un tag nelle ultime generazioni registrate.
    # Cap PIU' PERMISSIVO (era 2): con un modello dal repertorio limitato, un cap
    # troppo stretto bocciava famiglie legittime (<svg>, <figure>, <video>...).
    # La varieta' DENTRO un singolo batch resta garantita da xss_max_same_tag_per_batch.
    xss_history_tag_window: int = 20
    xss_history_tag_max_count: int = 4

    def __post_init__(self) -> None:
        if self.max_retries < 1:
            raise ValueError("max_retries deve essere almeno 1")
        if self.max_candidate_repair_attempts < 1:
            raise ValueError("max_candidate_repair_attempts deve essere almeno 1")
        if self.expected_payload_count is not None and self.expected_payload_count < 1:
            raise ValueError("expected_payload_count deve essere almeno 1 oppure None")
        if not 0.0 <= self.diversity_similarity_threshold <= 1.0:
            raise ValueError("diversity_similarity_threshold deve essere in [0, 1]")
        if self.xss_history_max_entries < 1:
            raise ValueError("xss_history_max_entries deve essere almeno 1")
        if self.xss_history_prompt_limit < 1:
            raise ValueError("xss_history_prompt_limit deve essere almeno 1")
        if not self.xss_history_filename.strip():
            raise ValueError("xss_history_filename non può essere vuoto")
        if self.xss_max_same_tag_per_batch < 1:
            raise ValueError("xss_max_same_tag_per_batch deve essere almeno 1")
        if self.xss_history_tag_window < 1:
            raise ValueError("xss_history_tag_window deve essere almeno 1")
        if self.xss_history_tag_max_count < 1:
            raise ValueError("xss_history_tag_max_count deve essere almeno 1")


class GeneratorAgent(XssRepairMixin, SqliRepairMixin, CmdRepairMixin):
    """Genera candidati e ripara individualmente quelli XSS/SQLi/cmd respinti.

    La logica per-tipo vive nei mixin ereditati; qui resta l'ossatura comune.
    """

    def __init__(
        self,
        config: GeneratorAgentConfig,
        prompt_builder: Callable[..., list[dict]],
        payload_validator: Optional[PayloadValidator] = None,
        sqli_validator: Optional[SQLiValidator] = None,
    ) -> None:
        self.config = config
        self.prompt_builder = prompt_builder
        self.payload_validator = payload_validator or PayloadValidator()
        self.sqli_validator = sqli_validator or SQLiValidator()
        Path(self.config.output_dir).mkdir(parents=True, exist_ok=True)

    def _attempt_seed(self, label: str, attempt: int) -> Optional[int]:
        """Seed per una chiamata al modello.

        - config.seed impostato -> seed deterministico (riproducibile) ma diverso
          per ogni tentativo, cosi' un retry non ripete lo stesso output.
        - config.seed = None (default) -> None: Ollama randomizza ad ogni chiamata,
          quindi ogni ESECUZIONE del tool produce payload diversi. Senza questo, un
          seed calcolato dall'hash degli input restava costante tra le run e il
          modello restituiva sempre gli stessi payload.
        """
        if not self.config.vary_seed_per_attempt:
            return self.config.seed
        if self.config.seed is not None:
            return abs(hash(f"{self.config.seed}::{label}::{attempt}")) & 0x7FFFFFFF
        return None

    def generate(
        self,
        vuln_type: str,
        filter_description: Optional[str] = None,
        dbms: str = "all",
    ) -> GenerationResult:
        """Genera un batch; per SQLi supporta un profilo singolo oppure tutti i DBMS."""
        normalized_vuln_type = vuln_type.strip().lower()
        if normalized_vuln_type not in _SQLI_VULN_NAMES:
            return self._generate_single(vuln_type, filter_description, dbms="unknown")

        selected_dbms = normalize_dbms(dbms)
        profiles = DBMS_PROFILES if selected_dbms == "all" else (selected_dbms,)
        successful_batches: list[GenerationResult] = []
        generation_errors: dict[str, str] = {}

        for profile in profiles:
            try:
                batch = self._generate_single(
                    vuln_type,
                    filter_description,
                    dbms=profile,
                )
                successful_batches.append(batch)
            except RuntimeError as exc:
                generation_errors[profile] = str(exc)
                logger.error(
                    "Generazione SQLi fallita per DBMS=%s; gli altri profili verranno comunque elaborati: %s",
                    profile,
                    exc,
                )

        if not successful_batches:
            details = " | ".join(f"{name}: {reason}" for name, reason in generation_errors.items())
            raise RuntimeError(
                "Nessun batch SQLi è stato generato correttamente. " + details
            )

        combined_payloads: list[PayloadCandidate] = []
        combined_raw_outputs: list[str] = []
        combined_candidate_errors: dict[str, str] = {}
        for batch in successful_batches:
            profile = normalize_dbms(batch.dbms)
            for candidate in batch.payloads:
                original_id = candidate.id
                candidate.id = f"{profile}_{original_id}"
                candidate.dbms = profile
                combined_payloads.append(candidate)
            for failed_id, reason in getattr(batch, "candidate_errors", {}).items():
                combined_candidate_errors[f"{profile}_{failed_id}"] = str(reason)
            if batch.raw_model_output:
                combined_raw_outputs.append(
                    f"--- DBMS {profile.upper()} ---\n{batch.raw_model_output}"
                )

        combined = GenerationResult(
            vuln_type=vuln_type,
            context=filter_description or "",
            payloads=combined_payloads,
            model=self.config.model,
            temperature=self.config.temperature,
            raw_model_output="\n\n".join(combined_raw_outputs),
            dbms=selected_dbms,
            dbms_errors=generation_errors,
            candidate_errors=combined_candidate_errors,
        )
        logger.info(
            "Generazione SQLi multi-DBMS completata: profili=%s, payload=%d, profili_falliti=%d",
            ", ".join(batch.dbms for batch in successful_batches),
            len(combined.payloads),
            len(generation_errors),
        )
        return combined

    def _generate_single(
        self,
        vuln_type: str,
        filter_description: Optional[str],
        *,
        dbms: str,
    ) -> GenerationResult:
        """Genera un batch iniziale, poi ripara i soli candidati respinti."""
        logger.info(
            "Avvio generazione: vuln_type=%s, dbms=%s, filter_description=%r, temperature=%.2f",
            vuln_type,
            dbms,
            filter_description,
            self.config.temperature,
        )

        base_messages = self._build_messages(vuln_type, filter_description, dbms=dbms)
        if vuln_type.strip().lower() == "xss" and self.config.validate_xss:
            base_messages = self._append_xss_family_context(base_messages)
        messages = [dict(message) for message in base_messages]
        last_error: Optional[Exception] = None

        for attempt in range(1, self.config.max_retries + 1):
            raw_output = ""
            try:
                batch_seed = self._attempt_seed(f"{vuln_type}::{dbms}::{filter_description}", attempt)
                raw_output = self._call_ollama(messages, seed=batch_seed)
                logger.debug("Risposta grezza ricevuta (%d caratteri)", len(raw_output))
                result = self._parse_output(
                    raw_output,
                    vuln_type,
                    filter_description,
                    dbms=dbms,
                )
                expected_count = self.config.expected_payload_count
                if expected_count is not None and len(result.payloads) != expected_count:
                    raise ValueError(
                        f"Batch iniziale incompleto per DBMS={dbms}: "
                        f"ricevuti {len(result.payloads)}, attesi {expected_count}. "
                        "Rigenera il batch con ID univoci e candidati distinti."
                    )

                normalized_vuln_type = vuln_type.strip().lower()

                if normalized_vuln_type == "xss" and self.config.validate_xss:
                    diversity_issues = _xss_batch_diversity_issues(result.payloads)
                    if diversity_issues:
                        raise ValueError(
                            "Batch XSS privo della diversita' strutturale minima richiesta "
                            "dal prompt: " + "; ".join(diversity_issues) + ". "
                            "Rigenera l'intero batch rispettando la regola di diversita'."
                        )
                    result = self._repair_rejected_xss_candidates(
                        result=result,
                        base_messages=base_messages,
                        filter_description=filter_description,
                    )
                elif normalized_vuln_type in _SQLI_VULN_NAMES:
                    result = self._repair_rejected_sqli_candidates(
                        result=result,
                        base_messages=base_messages,
                        filter_description=filter_description,
                        dbms=dbms,
                    )
                elif normalized_vuln_type in _CMD_VULN_NAMES:
                    result = self._repair_rejected_cmd_candidates(
                        result=result,
                        base_messages=base_messages,
                        filter_description=filter_description,
                    )

                expected_count = self.config.expected_payload_count
                if expected_count is not None and not result.payloads:
                    raise ValueError(
                        f"Nessun candidato valido per DBMS={dbms} dopo le riparazioni "
                        f"(attesi {expected_count})"
                    )

                if self.config.save_json:
                    self._persist(result)

                logger.info(
                    "Generazione completata: vuln_type=%s, dbms=%s, payload_ottenuti=%d, tentativo_iniziale=%d",
                    vuln_type,
                    dbms,
                    len(result.payloads),
                    attempt,
                )
                return result

            except (ValueError, json.JSONDecodeError) as exc:
                last_error = exc
                logger.warning(
                    "Tentativo iniziale %d/%d fallito (output/struttura non valida, DBMS=%s): %s",
                    attempt,
                    self.config.max_retries,
                    dbms,
                    exc,
                )
                messages = self._append_batch_error_feedback(messages, exc, raw_output)
                if attempt < self.config.max_retries:
                    time.sleep(self.config.retry_backoff_seconds * attempt)

            except requests.RequestException as exc:
                last_error = exc
                logger.warning(
                    "Tentativo iniziale %d/%d fallito (errore Ollama, DBMS=%s): %s",
                    attempt,
                    self.config.max_retries,
                    dbms,
                    exc,
                )
                if attempt < self.config.max_retries:
                    time.sleep(self.config.retry_backoff_seconds * attempt)

        logger.error(
            "Generazione fallita definitivamente per vuln_type=%s, DBMS=%s dopo %d tentativi iniziali",
            vuln_type,
            dbms,
            self.config.max_retries,
        )
        raise RuntimeError(
            f"Generazione fallita dopo {self.config.max_retries} tentativi "
            f"per vuln_type={vuln_type!r}, DBMS={dbms!r}. I candidati non validati "
            "non sono stati passati all'Agente Offuscatore."
        ) from last_error

    @staticmethod
    def _select_replacement_by_id(
        candidates: list[PayloadCandidate],
        payload_id: str,
    ) -> PayloadCandidate:
        """Estrae dalla risposta di riparazione il candidato con l'id atteso."""
        matching = [candidate for candidate in candidates if candidate.id == payload_id]
        if not matching:
            received_ids = [candidate.id for candidate in candidates]
            raise ValueError(
                f"La riparazione non contiene alcun elemento con id={payload_id!r} "
                f"(ricevuti: {received_ids!r})"
            )
        return matching[0]

    # ------------------------------------------------------------------
    # Near-duplicate: helper condivisi dai tre percorsi (XSS, SQLi, cmd).
    # Servono a intercettare quasi-copie tipo "1 AND 2=2" vs "1 AND 1=1"
    # oppure "<svg onload=alert(1)>" vs "<svg onload=alert(2)>" che
    # sfuggirebbero all'uguaglianza esatta di _find_duplicate_id.
    # ------------------------------------------------------------------
    def _find_structural_duplicate_id(
        self,
        candidate: PayloadCandidate,
        candidates_by_id: dict[str, PayloadCandidate],
        *,
        excluded_id: str,
    ) -> Optional[str]:
        fingerprint = _structural_fingerprint(candidate.raw)
        if not fingerprint:
            return None
        for other_id, other in candidates_by_id.items():
            if other_id == excluded_id:
                continue
            if fingerprint == _structural_fingerprint(other.raw):
                return other_id
        return None

    def _find_near_duplicate_id(
        self,
        candidate: PayloadCandidate,
        candidates_by_id: dict[str, PayloadCandidate],
        *,
        excluded_id: str,
    ) -> Optional[str]:
        structural_match = self._find_structural_duplicate_id(
            candidate, candidates_by_id, excluded_id=excluded_id
        )
        if structural_match:
            return structural_match
        for other_id, other in candidates_by_id.items():
            if other_id == excluded_id:
                continue
            if _similarity(candidate.raw, other.raw) >= self.config.diversity_similarity_threshold:
                return other_id
        return None

    def _add_batch_near_duplicates(
        self,
        candidates_by_id: dict[str, PayloadCandidate],
        original_order: list[str],
        issues_by_id: dict[str, list[str]],
        rejected_ids: list[str],
    ) -> None:
        """Aggiunge ai rejected i candidati quasi-copia di un altro del batch.

        Senza questo passaggio, un batch iniziale che contiene due payload
        quasi identici ma non esattamente uguali passerebbe la validazione
        e non verrebbe mai rigenerato. Con questo controllo i near-duplicate
        del batch finiscono nello stesso flusso di riparazione dei respinti
        dal validatore, cosi' vengono rigenerati finche' non diventano
        distinti (o finche' i tentativi si esauriscono).
        """
        for i, pid_a in enumerate(original_order):
            if pid_a in rejected_ids:
                continue
            cand_a = candidates_by_id[pid_a]
            for pid_b in original_order[i + 1:]:
                if pid_b in rejected_ids:
                    continue
                cand_b = candidates_by_id[pid_b]
                same_structure = (
                    _structural_fingerprint(cand_a.raw)
                    == _structural_fingerprint(cand_b.raw)
                )
                too_similar = (
                    _similarity(cand_a.raw, cand_b.raw)
                    >= self.config.diversity_similarity_threshold
                )
                if same_structure or too_similar:
                    if same_structure:
                        reason = (
                            f"La stessa struttura di payload e' gia' stata generata per {pid_a}; "
                            "cambiano soltanto valori/testo. Genera una famiglia strutturalmente diversa."
                        )
                    else:
                        reason = (
                            f"Payload troppo simile a {pid_a} nel batch; genera una struttura distinta, "
                            "non una modifica cosmetica."
                        )
                    issues_by_id.setdefault(pid_b, []).append(reason)
                    rejected_ids.append(pid_b)

    def _find_duplicate_id(
        self,
        candidate: PayloadCandidate,
        candidates_by_id: dict[str, PayloadCandidate],
        *,
        excluded_id: str,
    ) -> Optional[str]:
        normalized = _normalize_for_duplicate_check(candidate.raw)
        if not normalized:
            return None
        for other_id, other in candidates_by_id.items():
            if other_id == excluded_id:
                continue
            if _normalize_for_duplicate_check(other.raw) == normalized:
                return other_id
        return None

    @staticmethod
    def _append_batch_error_feedback(
        messages: list[dict],
        error: Exception,
        raw_output: str = "",
    ) -> list[dict]:
        """Aggiunge al retry sia la risposta precedente sia il motivo del rifiuto."""
        updated = [dict(message) for message in messages]

        if raw_output:
            updated.append({"role": "assistant", "content": raw_output})

        updated.append(
            {
                "role": "user",
                "content": (
                    f"La generazione precedente non ha superato la validazione.\n"
                    f"Errore rilevato: {error}\n\n"
                    "Correggi i candidati che hanno causato l'errore. "
                    "Rispetta il contesto dichiarato nel prompt e "
                    "restituisci nuovamente il JSON richiesto, mantenendo "
                    "il numero di elementi e gli ID univoci."
                ),
            }
        )
        return updated

    def _build_messages(
        self,
        vuln_type: str,
        filter_description: Optional[str],
        dbms: str = "unknown",
    ) -> list[dict]:
        if vuln_type.strip().lower() in _SQLI_VULN_NAMES:
            built = self.prompt_builder(vuln_type, filter_description, dbms=dbms)
        else:
            built = self.prompt_builder(vuln_type, filter_description)
        messages = [dict(message) for message in built]

        if self.config.expected_payload_count is not None:
            user_index = next(
                (index for index in range(len(messages) - 1, -1, -1)
                 if messages[index].get("role") == "user"),
                None,
            )
            if user_index is not None:
                messages[user_index]["content"] = (
                    str(messages[user_index].get("content", ""))
                    + f"\n\nVINCOLO: restituisci esattamente {self.config.expected_payload_count} "
                    "elementi nell'array 'payloads', con ID univoci."
                )

        return messages

    def _call_ollama(
        self,
        messages: list[dict],
        seed: Optional[int] = None,
    ) -> str:
        """Invia i messaggi a Ollama; il seed, se fornito, e' passato nelle options.

        - seed esplicito -> usato (deterministico per quella chiamata)
        - seed=None e config.seed impostato -> usato config.seed
        - seed=None e config.seed=None -> nessun seed (Ollama randomizza)

        Il parametro seed e' opzionale, cosi' i chiamanti esistenti
        (self._call_ollama(messages)) continuano a funzionare invariati.
        """
        url = f"{self.config.ollama_host}/api/chat"

        options: dict[str, Any] = {
            "temperature": self.config.temperature,
            "top_p": self.config.top_p,
            # Limita i token in uscita: un batch di payload JSON e' corto, cosi'
            # il modello non "divaga" generando testo inutile (piu' veloce).
            "num_predict": 512,
        }
        effective_seed = seed if seed is not None else self.config.seed
        if effective_seed is not None:
            options["seed"] = int(effective_seed)

        payload = {
            "model": self.config.model,
            "messages": messages,
            "stream": False,
            "format": "json",
            "options": options,
        }
        response = requests.post(url, json=payload, timeout=self.config.request_timeout_seconds)
        response.raise_for_status()
        data = response.json()
        try:
            return data["message"]["content"]
        except (KeyError, TypeError) as exc:
            raise ValueError("Risposta Ollama priva di message.content") from exc

    def _parse_output(
        self,
        raw_output: str,
        vuln_type: str,
        filter_description: Optional[str],
        dbms: str = "unknown",
    ) -> GenerationResult:
        """Parsa formato, ID e tipi; i controlli XSS/SQLi avvengono dopo."""
        parsed = json.loads(raw_output)
        payloads_raw = parsed.get("payloads") if isinstance(parsed, dict) else None
        if not isinstance(payloads_raw, list) or not payloads_raw:
            raise ValueError("Il campo 'payloads' manca o non è una lista non vuota")

        payloads: list[PayloadCandidate] = []
        ids_seen: set[str] = set()

        for index, item in enumerate(payloads_raw):
            if isinstance(item, str):
                payload_id = f"p{index + 1}"
                raw_value = item
                technique_hint = ""
                context_hint = ""
            elif isinstance(item, dict) and "raw" in item:
                payload_id = str(item.get("id", f"p{index + 1}")).strip()
                raw_value = item.get("raw")
                technique_hint = item.get("technique_hint", "")
                context_hint = item.get("context_hint", "")
            else:
                raise ValueError(
                    f"Formato payload non riconosciuto all'indice {index}: {item!r}"
                )

            if not payload_id:
                raise ValueError(f"ID vuoto per il payload all'indice {index}")
            if payload_id in ids_seen:
                raise ValueError(
                    f"ID duplicato nella risposta del generatore: {payload_id!r}"
                )
            if not isinstance(raw_value, str):
                raise ValueError(f"Il campo raw di {payload_id!r} deve essere una stringa")
            if not isinstance(technique_hint, str):
                technique_hint = str(technique_hint)
            if not isinstance(context_hint, str):
                context_hint = str(context_hint)

            ids_seen.add(payload_id)
            payloads.append(
                PayloadCandidate(
                    id=payload_id,
                    raw=raw_value,
                    technique_hint=technique_hint,
                    dbms=dbms,
                    context_hint=context_hint,
                )
            )

        return GenerationResult(
            vuln_type=vuln_type,
            context=filter_description or "",
            payloads=payloads,
            model=self.config.model,
            temperature=self.config.temperature,
            raw_model_output=raw_output,
            dbms=dbms,
        )

    def _persist(self, result: GenerationResult) -> None:
        dbms_suffix = f"_{result.dbms}" if result.dbms and result.dbms != "unknown" else ""
        filename = f"{result.vuln_type}{dbms_suffix}_{uuid.uuid4().hex[:8]}.json"
        path = Path(self.config.output_dir) / filename
        with path.open("w", encoding="utf-8") as file:
            json.dump(result.to_dict(), file, ensure_ascii=False, indent=2)
        logger.info("Risultato validato salvato in %s (%d payload)", path, len(result.payloads))