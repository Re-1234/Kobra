"""Agente Generatore con riparazione mirata dei candidati non validi.

Il modello genera inizialmente il batch richiesto. Per XSS e SQLi i candidati
vengono validati singolarmente: quelli accettati sono conservati, mentre
soltanto quelli respinti vengono riproposti al modello con lo stesso ID e con
il feedback specifico del validatore.

La validazione SQLi include controlli di sicurezza indipendenti dal prompt:
i candidati contenenti comandi SQL che modificano o cancellano dati/schema
vengono respinti e non possono raggiungere l'Agente Offuscatore.

La validazione è statica: non dimostra l'esecuzione né la vulnerabilità reale.
"""

from __future__ import annotations

import json
import logging
import re
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

import requests

from Models import PayloadCandidate, GenerationResult
from Generatore.payload_validator import PayloadValidator, XSS_GENERATION_RULES
from Generatore.sql_validator import DBMS_PROFILES, SQLiValidator, normalize_dbms, SQL_INPUT_PLACEHOLDER
from Generatore.Context_analyzer import analyze_application_context
from Generatore.sql_artifact_generator import build_parameterized_auth_query
from Generatore.sql_test_case_generator import build_auth_input_test_cases

logger = logging.getLogger(__name__)

_SQLI_VULN_NAMES = {"sqli", "sql-injection", "sql_injection"}


def _sql_structure_fingerprint(value: str, dbms: str = "unknown") -> str:
    """Firma euristica per individuare duplicati SQL con soli valori diversi.

    Non prova equivalenza SQL; rimuove commenti/letterali e normalizza i numeri
    per intercettare copie cosmetiche, ad esempio una stessa condizione con
    costanti differenti.
    """
    text = value or ""
    profile = normalize_dbms(dbms)
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.DOTALL)
    if profile == "mysql":
        text = re.sub(r"--(?=\s|$)[^\r\n]*", " ", text)
        text = re.sub(r"(?m)^\s*#.*$", " ", text)
        text = re.sub(r"`[^`]*`", " <identifier> ", text)
    else:
        text = re.sub(r"--[^\r\n]*", " ", text)
    text = re.sub(r"'(?:''|\\.|[^'])*'", " <literal> ", text)
    text = re.sub(r'"(?:""|\\.|[^"])*"', " <literal> ", text)
    if profile == "sqlserver":
        text = re.sub(r"\[(?:[^\]]|\]\])*\]", " <identifier> ", text)
    text = re.sub(r"\b\d+(?:\.\d+)?\b", " <number> ", text)
    return re.sub(r"\s+", " ", text).strip().casefold()


@dataclass
class GeneratorAgentConfig:
    ollama_host: str = "http://localhost:11434"
    model: str = "llama3.2"
    temperature: float = 0.8
    top_p: float = 0.9
    # Retry per errori di rete, JSON o struttura del batch iniziale.
    max_retries: int = 3
    # Retry indipendenti per correggere ciascun candidato XSS/SQLi respinto.
    max_candidate_repair_attempts: int = 5
    retry_backoff_seconds: float = 2.0
    request_timeout_seconds: int = 120
    output_dir: str = "output/generated_payloads"
    save_json: bool = False
    validate_xss: bool = True
    expected_payload_count: Optional[int] = None

    def __post_init__(self) -> None:
        if self.max_retries < 1:
            raise ValueError("max_retries deve essere almeno 1")
        if self.max_candidate_repair_attempts < 1:
            raise ValueError("max_candidate_repair_attempts deve essere almeno 1")
        if self.expected_payload_count is not None and self.expected_payload_count < 1:
            raise ValueError("expected_payload_count deve essere almeno 1 oppure None")


class GeneratorAgent:
    """Genera i candidati e corregge individualmente quelli XSS/SQLi respinti."""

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

        from Generatore.sql_validator import SQL_INPUT_PLACEHOLDER
        context_text = (filter_description or "").strip()
        if not context_text:
            raise ValueError(
                "Per SQLi è obbligatorio descrivere il contesto applicativo e gli input da testare. "
                "La query SQL con un segnaposto è facoltativa."
            )
        if SQL_INPUT_PLACEHOLDER in context_text and context_text.count(SQL_INPUT_PLACEHOLDER) != 1:
            raise ValueError(
                f"La query SQL opzionale deve contenere esattamente un segnaposto "
                f"{SQL_INPUT_PLACEHOLDER!r}, oppure va fornita una descrizione in linguaggio naturale."
            )

        selected_dbms = normalize_dbms(dbms)
        if selected_dbms == "unknown":
            raise ValueError("Per SQLi selezionare MySQL, PostgreSQL, SQLite, SQL Server oppure all.")

        # In modalità descrittiva il risultato richiesto è codice SQL completo,
        # non valori ordinari da inserire nei campi username/password.
        if SQL_INPUT_PLACEHOLDER not in context_text:
            return self._generate_descriptive_sql_artifacts(
                vuln_type=vuln_type, context_description=context_text, dbms=selected_dbms
            )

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

        # Anche un profilo senza candidati validi resta rappresentato nel risultato.
        # In questo modo report e orchestratore possono mostrare tutti i DBMS richiesti.
        if not successful_batches:
            combined = GenerationResult(
                vuln_type=vuln_type,
                context=filter_description or "",
                payloads=[],
                model=self.config.model,
                temperature=self.config.temperature,
                dbms=selected_dbms,
                dbms_errors=generation_errors,
                candidate_errors={},
            )
            logger.error(
                "Nessun profilo SQLi ha prodotto un batch utilizzabile: %s",
                generation_errors,
            )
            return combined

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
            for candidate_id, reason in (getattr(batch, "candidate_errors", {}) or {}).items():
                combined_candidate_errors[f"{profile}_{candidate_id}"] = reason
            if not batch.payloads and getattr(batch, "candidate_errors", None):
                generation_errors.setdefault(
                    profile,
                    "Nessun candidato del profilo ha superato la validazione/riparazione.",
                )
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

    def _generate_descriptive_sql_artifacts(
        self, *, vuln_type: str, context_description: str, dbms: str
    ) -> GenerationResult:
        """Genera template applicativi e casi diagnostici SQL parametrizzati.

        Il template applicativo resta distinto dai casi di test. Questi ultimi
        verificano la gestione letterale di valori innocui tramite parametri bind.
        """
        analysis = analyze_application_context(context_description)
        profiles = DBMS_PROFILES if dbms == "all" else (dbms,)
        candidates: list[PayloadCandidate] = []
        candidate_errors: dict[str, str] = {}
        dbms_errors: dict[str, str] = {}
        raw_outputs: list[str] = []

        for profile in profiles:
            try:
                template_id = f"{profile}_template_p1"
                template = build_parameterized_auth_query(analysis, profile)
                assessment = self.sqli_validator.validate_payload(
                    payload_id=template_id, value=template.sql, dbms=profile,
                    context_hint="sql-artifact:parameterized-auth-query",
                )
                if not assessment.accepted:
                    raise ValueError("Template non valido: " + " | ".join(assessment.issues))
                candidates.append(PayloadCandidate(
                    id=template_id, raw=template.sql, dbms=profile,
                    context_hint="sql-artifact:parameterized-auth-query",
                    artifact_type="sql_statement",
                    metadata={"assumptions": list(template.assumptions), "notes": list(template.notes)},
                ))
                raw_outputs.append(f"--- {profile.upper()} TEMPLATE ---\n{template.sql}")

                test_cases = build_auth_input_test_cases(analysis, profile)
                for index, case in enumerate(test_cases, start=1):
                    candidate_id = f"{profile}_test_p{index}"
                    test_assessment = self.sqli_validator.validate_payload(
                        payload_id=candidate_id, value=case.sql, dbms=profile,
                        context_hint=f"sql-test-case:{case.name}",
                    )
                    if not test_assessment.accepted:
                        candidate_errors[candidate_id] = " | ".join(test_assessment.issues)
                        continue
                    metadata = {
                        "test_name": case.name,
                        "parameters": dict(case.parameters),
                        "expected_behavior": case.expected_behavior,
                        "purpose": case.purpose,
                        "assumptions": list(case.assumptions),
                    }
                    candidates.append(PayloadCandidate(
                        id=candidate_id, raw=case.sql, dbms=profile,
                        context_hint=f"sql-test-case:{case.name}",
                        artifact_type="sql_test_case", metadata=metadata,
                    ))
                    raw_outputs.append(
                        f"--- {profile.upper()} TEST {case.name} ---\n{case.sql}\n"
                        f"PARAMETRI: {case.parameters}"
                    )
                logger.info(
                    "Generati template e casi diagnostici SQL per DBMS=%s (test_cases=%d)",
                    profile, len(test_cases),
                )
            except (ValueError, TypeError) as exc:
                dbms_errors[profile] = str(exc)
                candidate_errors[f"{profile}_template_p1"] = str(exc)
                logger.warning("Artefatti SQL non generati per DBMS=%s: %s", profile, exc)

        return GenerationResult(
            vuln_type=vuln_type, context=context_description, payloads=candidates,
            model=f"{self.config.model} + ContextAnalyzer + SQLTestCaseBuilder",
            temperature=self.config.temperature, raw_model_output="\n\n".join(raw_outputs),
            dbms=dbms, dbms_errors=dbms_errors, candidate_errors=candidate_errors,
        )

    def _generate_single(
        self,
        vuln_type: str,
        filter_description: Optional[str],
        *,
        dbms: str,
    ) -> GenerationResult:
        """Genera e valida un singolo batch associato a un solo DBMS."""
        logger.info(
            "Avvio generazione: vuln_type=%s, dbms=%s, filter_description=%r, temperature=%.2f",
            vuln_type,
            dbms,
            filter_description,
            self.config.temperature,
        )

        base_messages = self._build_messages(vuln_type, filter_description, dbms=dbms)
        messages = [dict(message) for message in base_messages]
        last_error: Optional[Exception] = None

        for attempt in range(1, self.config.max_retries + 1):
            raw_output = ""
            try:
                raw_output = self._call_ollama(messages)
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
                        f"Numero di payload errato per DBMS={dbms}: attesi {expected_count}, "
                        f"ricevuti {len(result.payloads)}"
                    )

                normalized_vuln_type = vuln_type.strip().lower()
                if normalized_vuln_type == "xss" and self.config.validate_xss:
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

    def _repair_rejected_xss_candidates(
        self,
        *,
        result: GenerationResult,
        base_messages: list[dict],
        filter_description: Optional[str],
    ) -> GenerationResult:
        """Punto d'ingresso XSS verso il ciclo comune di riparazione."""
        return self._repair_rejected_candidates(
            result=result,
            base_messages=base_messages,
            filter_description=filter_description,
            dbms="unknown",
        )

    def _repair_rejected_sqli_candidates(
        self,
        *,
        result: GenerationResult,
        base_messages: list[dict],
        filter_description: Optional[str],
        dbms: str = "unknown",
    ) -> GenerationResult:
        """Punto d'ingresso SQLi verso lo stesso ciclo comune usato da XSS."""
        return self._repair_rejected_candidates(
            result=result,
            base_messages=base_messages,
            filter_description=filter_description,
            dbms=dbms,
        )

    def _repair_rejected_candidates(
        self,
        *,
        result: GenerationResult,
        base_messages: list[dict],
        filter_description: Optional[str],
        dbms: str = "unknown",
    ) -> GenerationResult:
        """Valida e ripara i candidati uno per volta per qualunque vulnerabilità.

        La pipeline è unica: stesso ciclo, stessa politica di retry e stesso
        criterio di conservazione. Cambiano soltanto il validatore e il prompt
        specifici della vulnerabilità. Una riparazione fallita elimina SOLO
        quel candidato e viene registrata in ``candidate_errors``.
        """
        is_sqli = result.vuln_type.strip().lower() in _SQLI_VULN_NAMES
        candidates_by_id = {candidate.id: candidate for candidate in result.payloads}
        original_order = [candidate.id for candidate in result.payloads]
        candidate_errors = dict(getattr(result, "candidate_errors", {}) or {})
        repair_raw_outputs: list[str] = [result.raw_model_output]

        if is_sqli:
            initial_validation = self.sqli_validator.validate_batch(result, dbms=dbms)
        else:
            initial_validation = self.payload_validator.validate_batch(result)

        rejected_by_id = {
            assessment.payload_id: list(assessment.issues)
            for assessment in initial_validation.rejected
        }

        # Il validatore SQL controlla i duplicati testuali. Qui aggiungiamo un
        # controllo euristico sulla struttura, così cambiare solo i numeri non
        # fa passare due copie della stessa famiglia logica.
        if is_sqli:
            prior_candidates: dict[str, PayloadCandidate] = {}
            for payload_id in original_order:
                candidate = candidates_by_id[payload_id]
                duplicate_of = self._find_duplicate_id(
                    candidate, prior_candidates, excluded_id=payload_id
                )
                if duplicate_of:
                    issues = rejected_by_id.setdefault(payload_id, [])
                    message = (
                        f"Struttura SQL ridondante rispetto a {duplicate_of}: "
                        "cambiano solo valori o dettagli cosmetici."
                    )
                    if message not in issues:
                        issues.append(message)
                prior_candidates[payload_id] = candidate

        if not rejected_by_id:
            return result

        for payload_id in original_order:
            initial_issues = rejected_by_id.get(payload_id)
            if not initial_issues or payload_id not in candidates_by_id:
                continue

            current_candidate = candidates_by_id[payload_id]
            current_issues = list(initial_issues)
            repaired = False

            # Ricalcola il controllo rispetto ai candidati ancora presenti:
            # se un duplicato precedente è stato scartato, questo elemento
            # potrebbe non richiedere più una riparazione.
            current_assessment = self._validate_candidate(
                current_candidate,
                result.vuln_type,
                dbms=dbms,
                query_template=result.context,
            )
            current_issues = list(current_assessment.issues)
            duplicate_of = self._find_duplicate_id(
                current_candidate, candidates_by_id, excluded_id=payload_id
            )
            if duplicate_of:
                current_issues.append(
                    f"Payload duplicato rispetto a {duplicate_of}; ogni ID deve avere un valore distinto."
                )
            if not current_issues:
                continue

            logger.warning(
                "Candidato %s respinto: id=%s; avvio riparazione mirata (%d tentativi massimi). Problemi: %s",
                "SQLi" if is_sqli else "XSS",
                payload_id,
                self.config.max_candidate_repair_attempts,
                " | ".join(current_issues),
            )

            for repair_attempt in range(1, self.config.max_candidate_repair_attempts + 1):
                if is_sqli:
                    repair_messages = self._build_sqli_candidate_repair_messages(
                        base_messages=base_messages,
                        candidate=current_candidate,
                        issues=current_issues,
                        filter_description=filter_description,
                        repair_attempt=repair_attempt,
                    )
                else:
                    repair_messages = self._build_candidate_repair_messages(
                        base_messages=base_messages,
                        candidate=current_candidate,
                        issues=current_issues,
                        filter_description=filter_description,
                        repair_attempt=repair_attempt,
                    )

                try:
                    raw_repair = self._call_ollama(repair_messages)
                    repair_raw_outputs.append(raw_repair)
                    replacement_result = self._parse_output(
                        raw_repair,
                        result.vuln_type,
                        filter_description,
                        dbms=dbms,
                    )

                    # Alcuni modelli ignorano il vincolo "un solo elemento" e
                    # restituiscono nuovamente il batch. Si seleziona SOLO l'ID
                    # richiesto; non si attribuisce mai un altro ID al candidato.
                    replacement = self._select_replacement_by_id(
                        replacement_result.payloads, payload_id
                    )
                    if len(replacement_result.payloads) > 1:
                        logger.warning(
                            "La riparazione di %s ha restituito %d elementi; uso esclusivamente %s",
                            payload_id,
                            len(replacement_result.payloads),
                            payload_id,
                        )

                    replacement.id = payload_id
                    if not replacement.technique_hint:
                        replacement.technique_hint = current_candidate.technique_hint
                    if is_sqli:
                        replacement.dbms = dbms
                        if not replacement.context_hint:
                            replacement.context_hint = current_candidate.context_hint
                    else:
                        replacement.dbms = current_candidate.dbms
                        replacement.context_hint = current_candidate.context_hint

                    assessment = self._validate_candidate(
                        replacement,
                        result.vuln_type,
                        dbms=dbms,
                        query_template=result.context,
                    )
                    replacement_issues = list(assessment.issues)
                    duplicate_of = self._find_duplicate_id(
                        replacement, candidates_by_id, excluded_id=payload_id
                    )
                    if duplicate_of:
                        replacement_issues.append(
                            f"Payload duplicato rispetto a {duplicate_of}; "
                            "proponi una variante distinta mantenendo lo stesso ID."
                        )

                    if not replacement_issues:
                        candidates_by_id[payload_id] = replacement
                        candidate_errors.pop(payload_id, None)
                        repaired = True
                        logger.info(
                            "Candidato %s corretto: id=%s, tentativo_riparazione=%d/%d",
                            "SQLi" if is_sqli else "XSS",
                            payload_id,
                            repair_attempt,
                            self.config.max_candidate_repair_attempts,
                        )
                        break

                    current_candidate = replacement
                    current_issues = replacement_issues
                    logger.warning(
                        "Riparazione %s non superata: id=%s, tentativo=%d/%d, problemi=%s",
                        "SQLi" if is_sqli else "XSS",
                        payload_id,
                        repair_attempt,
                        self.config.max_candidate_repair_attempts,
                        " | ".join(current_issues),
                    )

                except (ValueError, json.JSONDecodeError) as exc:
                    current_issues = [str(exc)]
                    logger.warning(
                        "Risposta di riparazione %s non valida: id=%s, tentativo=%d/%d: %s",
                        "SQLi" if is_sqli else "XSS",
                        payload_id,
                        repair_attempt,
                        self.config.max_candidate_repair_attempts,
                        exc,
                    )
                except requests.RequestException as exc:
                    current_issues = [f"Errore temporaneo nella richiesta a Ollama: {exc}"]
                    logger.warning(
                        "Errore Ollama durante la riparazione %s: id=%s, tentativo=%d/%d: %s",
                        "SQLi" if is_sqli else "XSS",
                        payload_id,
                        repair_attempt,
                        self.config.max_candidate_repair_attempts,
                        exc,
                    )

                if repair_attempt < self.config.max_candidate_repair_attempts:
                    time.sleep(self.config.retry_backoff_seconds * repair_attempt)

            if not repaired:
                details = " | ".join(current_issues) or "problema non specificato"
                original_details = " | ".join(initial_issues)
                candidate_errors[payload_id] = (
                    f"Riparazione fallita dopo {self.config.max_candidate_repair_attempts} tentativi. "
                    f"Problemi iniziali: {original_details}. Ultimo esito: {details}"
                )
                candidates_by_id.pop(payload_id, None)
                logger.error(
                    "Candidato %s escluso senza scartare il batch: id=%s; %s",
                    "SQLi" if is_sqli else "XSS",
                    payload_id,
                    candidate_errors[payload_id],
                )

        accepted_payloads = [
            candidates_by_id[payload_id]
            for payload_id in original_order
            if payload_id in candidates_by_id
        ]

        repaired_result = GenerationResult(
            vuln_type=result.vuln_type,
            context=result.context,
            payloads=accepted_payloads,
            model=result.model,
            temperature=result.temperature,
            raw_model_output="\n\n--- RIPARAZIONI MIRATE ---\n\n".join(
                output for output in repair_raw_outputs if output
            ),
            dbms=dbms if is_sqli else getattr(result, "dbms", "unknown"),
            dbms_errors=dict(getattr(result, "dbms_errors", {}) or {}),
            candidate_errors=candidate_errors,
        )

        # Ultimo controllo sul batch completo: eventuali residui non validi
        # vengono isolati e registrati, senza annullare gli altri candidati.
        if repaired_result.payloads:
            if is_sqli:
                final_validation = self.sqli_validator.validate_batch(
                    repaired_result, dbms=dbms
                )
            else:
                final_validation = self.payload_validator.validate_batch(repaired_result)

            for assessment in final_validation.rejected:
                rejected_id = assessment.payload_id
                candidate_errors[rejected_id] = (
                    "Il candidato non ha superato la validazione finale: "
                    + (" | ".join(assessment.issues) or "errore non specificato")
                )
                candidates_by_id.pop(rejected_id, None)
                logger.error(
                    "Candidato escluso dopo validazione finale: id=%s; %s",
                    rejected_id,
                    candidate_errors[rejected_id],
                )

        repaired_result.payloads = [
            candidates_by_id[payload_id]
            for payload_id in original_order
            if payload_id in candidates_by_id
        ]
        repaired_result.candidate_errors = candidate_errors

        logger.info(
            "Validazione %s completata: mantenuti=%d, scartati=%d",
            "SQLi" if is_sqli else "XSS",
            len(repaired_result.payloads),
            len(candidate_errors),
        )
        return repaired_result

    def _validate_candidate(
        self,
        candidate: PayloadCandidate,
        vuln_type: str,
        *,
        dbms: str = "unknown",
        query_template: str = "",
    ):
        """Adatta l'interfaccia dei due validatori allo stesso contratto."""
        if vuln_type.strip().lower() in _SQLI_VULN_NAMES:
            return self.sqli_validator.validate_payload(
                payload_id=candidate.id,
                value=candidate.raw,
                dbms=dbms,
                context_hint=candidate.context_hint,
                query_template=query_template,
            )
        return self.payload_validator.validate_payload(
            candidate.id,
            candidate.raw,
            vuln_type,
        )

    @staticmethod
    def _select_replacement_by_id(
        candidates: list[PayloadCandidate], expected_id: str
    ) -> PayloadCandidate:
        """Seleziona il candidato con l'ID richiesto anche se il modello restituisce un batch."""
        received_ids = [candidate.id for candidate in candidates]
        matches = [candidate for candidate in candidates if candidate.id == expected_id]
        if not matches:
            raise ValueError(
                f"La riparazione non contiene alcun elemento con id={expected_id!r} "
                f"(ricevuti: {received_ids})"
            )
        if len(matches) > 1:
            raise ValueError(
                f"La riparazione contiene più elementi con id={expected_id!r}; "
                "l'ID deve essere univoco."
            )
        return matches[0]

    def _build_sqli_candidate_repair_messages(
        self,
        *,
        base_messages: list[dict],
        candidate: PayloadCandidate,
        issues: list[str],
        filter_description: Optional[str],
        repair_attempt: int,
    ) -> list[dict]:
        """Costruisce feedback SQLi sia per query nota sia per contesto descrittivo."""
        from Generatore.sql_validator import SQL_INPUT_PLACEHOLDER

        system_prompt = next(
            (str(message.get("content", "")) for message in base_messages if message.get("role") == "system"),
            "Assistente per test SQL non distruttivi in un laboratorio autorizzato.",
        )
        original_user_prompt = next(
            (str(message.get("content", "")) for message in reversed(base_messages) if message.get("role") == "user"),
            "Generazione di input di verifica SQLi per un laboratorio locale.",
        )
        context_text = (filter_description or "").strip()
        has_query_template = context_text.count(SQL_INPUT_PLACEHOLDER) == 1
        issue_text = "\n".join(f"- {issue}" for issue in issues) or "- candidato non valido"

        if has_query_template:
            context_rules = (
                "È stata fornita una query concreta con segnaposto. Il valore da restituire "
                "deve restare un dato sintetico letterale che non cambi la struttura della query. "
                "Non cambiare tabelle, colonne, alias o struttura."
            )
        else:
            context_rules = (
                "È stata fornita soltanto una descrizione in linguaggio naturale, non la query reale. "
                "Usala come ipotesi sui campi di input senza inventare tabelle, colonne o query. "
                "Restituisci un normale dato sintetico per il campo indicato, non un frammento SQL."
            )

        user_prompt = f"""CONTESTO ORIGINALE E REGOLE DEL PROFILO:
{original_user_prompt}

RIPARAZIONE MIRATA SQLi {repair_attempt}
Correggi SOLTANTO il candidato indicato. Non rigenerare gli altri ID.

ID da mantenere esattamente: {candidate.id}
DBMS/dialetto di destinazione: {candidate.dbms or 'unknown'}
Descrizione del contesto fornita dall'utente: {context_text or 'non specificato'}
Contesto specifico del candidato: {candidate.context_hint or 'non specificato'}
Valore raw da correggere:
{candidate.raw}

ERRORI RILEVATI DAL VALIDATORE:
{issue_text}

ISTRUZIONI:
- {context_rules}
- Il campo raw deve contenere un dato sintetico ordinario (ad esempio un username fittizio, un nome con apostrofo interno o una stringa Unicode), non una query o un frammento SQL.
- context_hint deve iniziare con "safe-input:" e specificare il campo (ad esempio safe-input:username o safe-input:password).
- Non produrre login bypass, tautologie booleane, operatori SQL, troncamento tramite commenti, UNION,
  query multiple, lettura/esfiltrazione di dati o operazioni che modificano dati/schema.
- Non accedere a file, credenziali, shell o funzioni amministrative.
- Mantieni lo stesso ID e conserva technique_hint quando ancora valido.
- Se non esiste una correzione coerente e non distruttiva, non inventare testo.

Restituisci ESCLUSIVAMENTE un oggetto JSON valido con la seguente struttura e UN SOLO elemento nell'array payloads:
{{
  "payloads": [
    {{
      "id": "{candidate.id}",
      "raw": "valore corretto",
      "technique_hint": "...",
      "context_hint": "campo o contesto di input, con le incertezze note"
    }}
  ]
}}
Non aggiungere altri ID né testo fuori dal JSON.
""".strip()

        return [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ]

    def _build_candidate_repair_messages(
        self,
        *,
        base_messages: list[dict],
        candidate: PayloadCandidate,
        issues: list[str],
        filter_description: Optional[str],
        repair_attempt: int,
    ) -> list[dict]:
        system_prompt = next(
            (str(message.get("content", "")) for message in base_messages if message.get("role") == "system"),
            "Sei un assistente che supporta test di sicurezza in un laboratorio locale autorizzato.",
        )
        original_user_prompt = next(
            (str(message.get("content", "")) for message in reversed(base_messages) if message.get("role") == "user"),
            "Generazione di un candidato XSS dimostrativo per un laboratorio locale.",
        )
        issue_text = "\n".join(f"- {issue}" for issue in issues) or "- candidato non plausibile"

        user_prompt = f"""CONTESTO ORIGINALE (solo come contesto del task):
{original_user_prompt}

RIPARAZIONE MIRATA {repair_attempt}
Devi correggere SOLTANTO il candidato indicato qui sotto. Non rigenerare gli altri ID.

ID da mantenere esattamente: {candidate.id}
Descrizione del filtro/contesto: {filter_description or 'non specificato'}
Candidato respinto:
{candidate.raw}

ERRORI RILEVATI DAL VALIDATORE:
{issue_text}

Restituisci ESCLUSIVAMENTE JSON valido con un array 'payloads' contenente ESATTAMENTE un elemento,
con ID '{candidate.id}' e campi 'raw' e 'technique_hint'. Restituisci ESATTAMENTE un solo elemento, non altri ID e non aggiungere testo.
La nuova proposta deve correggere gli errori elencati, restare coerente con il contesto di test
originario e non essere una semplice stringa di testo o un markup che non rappresenta un candidato
XSS nel normale contesto indicato. Non inventare una soluzione se non riesci a correggerlo.

{XSS_GENERATION_RULES}
""".strip()

        return [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ]

    @staticmethod
    def _normalize_for_duplicate_check(value: str) -> str:
        return re.sub(r"\s+", " ", value.strip()).casefold()

    def _find_duplicate_id(
        self,
        candidate: PayloadCandidate,
        candidates_by_id: dict[str, PayloadCandidate],
        *,
        excluded_id: str,
    ) -> Optional[str]:
        normalized = self._normalize_for_duplicate_check(candidate.raw)
        if not normalized:
            return None
        candidate_dbms = normalize_dbms(getattr(candidate, "dbms", "unknown"))
        candidate_context = (getattr(candidate, "context_hint", "") or "").strip().casefold()
        candidate_fingerprint = (
            _sql_structure_fingerprint(candidate.raw, candidate_dbms)
            if candidate_dbms in DBMS_PROFILES
            else ""
        )
        for other_id, other in candidates_by_id.items():
            if other_id == excluded_id:
                continue
            if self._normalize_for_duplicate_check(other.raw) == normalized:
                return other_id

            other_dbms = normalize_dbms(getattr(other, "dbms", "unknown"))
            other_context = (getattr(other, "context_hint", "") or "").strip().casefold()
            if (
                candidate_fingerprint
                and candidate_dbms == other_dbms
                and candidate_context == other_context
            ):
                other_fingerprint = _sql_structure_fingerprint(other.raw, other_dbms)
                if candidate_fingerprint == other_fingerprint:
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
                    "Rispetta il contesto SQL dichiarato nel prompt e "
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

        if vuln_type.lower() == "xss" and self.config.validate_xss:
            user_index = next(
                (index for index in range(len(messages) - 1, -1, -1)
                 if messages[index].get("role") == "user"),
                None,
            )
            if user_index is not None:
                messages[user_index]["content"] = (
                    str(messages[user_index].get("content", ""))
                    + "\n\n"
                    + XSS_GENERATION_RULES
                )
        return messages

    def _call_ollama(self, messages: list[dict]) -> str:
        url = f"{self.config.ollama_host}/api/chat"
        payload = {
            "model": self.config.model,
            "messages": messages,
            "stream": False,
            "format": "json",
            "options": {
                "temperature": self.config.temperature,
                "top_p": self.config.top_p,
            },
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
        """Parsa formato, ID e tipi; i controlli XSS/SQLi avvengono dopo.

        Separare il parsing dalla validazione semantica permette di conservare
        i candidati corretti e riparare singolarmente soltanto quelli respinti.
        """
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
                artifact_type = "input_value"
            elif isinstance(item, dict) and "raw" in item:
                payload_id = str(item.get("id", f"p{index + 1}")).strip()
                raw_value = item.get("raw")
                technique_hint = item.get("technique_hint", "")
                context_hint = item.get("context_hint", "")
                artifact_type = item.get("artifact_type", "input_value")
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
                    artifact_type=str(artifact_type or "input_value"),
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
