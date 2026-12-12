"""Agente Generatore con riparazione mirata dei candidati XSS e SQLi.

Sia per XSS che per SQLi si segue lo STESSO percorso architetturale: il
modello genera un batch, ogni candidato viene validato singolarmente, e
soltanto i candidati respinti vengono riproposti al modello con lo stesso ID
e con il feedback specifico del validatore - i candidati gia' accettati non
vengono mai rigenerati. I due percorsi usano metodi/validator diversi (XSS usa
PayloadValidator, SQLi usa SQLiValidator) ma la stessa forma: valida il batch,
isola i respinti, ripara uno alla volta, scarta solo chi non si ripara entro
il numero massimo di tentativi senza buttare via gli altri candidati validi.

La validazione SQLi include controlli di sicurezza indipendenti dal prompt:
i candidati contenenti comandi SQL che modificano o cancellano dati/schema
vengono respinti e non possono raggiungere l'Agente Offuscatore.

La validazione è statica: non dimostra l'esecuzione né la vulnerabilità reale.
"""

from __future__ import annotations

import json
import logging
import re
from collections import Counter
from difflib import SequenceMatcher
import random
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Optional

import requests

from Models import PayloadCandidate, GenerationResult
from Generatore.payload_validator import PayloadValidator, XSS_GENERATION_RULES
from Generatore.sql_validator import DBMS_PROFILES, SQLiValidator, normalize_dbms
from Generatore.Xss_generation_lib import (
    _SQLI_REPAIR_EXAMPLE_VARIANTS,
    _XSS_REPAIR_EXAMPLE_VARIANTS,
    _normalize_for_duplicate_check,
    _pick_repair_examples,
    _similarity,
    _structural_fingerprint,
    _xss_batch_diversity_issues,
    _xss_markup_integrity_issues,
    _xss_primary_tag_family,
)

logger = logging.getLogger(__name__)

_SQLI_VULN_NAMES = {"sqli", "sql-injection", "sql_injection"}

# Controllo di REALISMO dei frammenti SQLi (enforcement a livello di codice,
# stessa logica della diversita' XSS: un candidato che non e' un'iniezione
# plausibile viene respinto qui e quindi riparato/rigenerato dall'LLM).
# Un input reale si aggancia a un punto di inserimento: o CHIUDE una stringa
# esterna (breakout con apice), o segue un valore del campo. Non puo' iniziare
# con un connettore booleano "sospeso" (es. " AND 1=1"): nella query reale
# (WHERE campo = <input>) diventerebbe "= AND 1=1", sintatticamente rotto.
_SQLI_LEADING_CONNECTOR_RE = re.compile(r"^\s*(and|or|not|where|having)\b", re.IGNORECASE)
_SQLI_VALUE_START_RE = re.compile(r"^\s*(?:['\"(]|\d|[A-Za-z_])")

# Pool deterministico di breakout per contesto TESTUALE/login. In un login il
# modello (llama3.2) insiste nel produrre payload numerici non quotati, che non
# si iniettano in un campo tra apici e quindi finiscono scartati: la resa crolla
# e i pochi superstiti sono identici tra DBMS (il dedup dell'offuscatore li
# elimina). Questi frammenti sono gia' validati (SQLiValidator + realismo) e sono
# tutti sotto la soglia di similarita' tra loro, cosi' danno varianti distinte per
# ogni profilo DBMS. Sono usati come riparazione deterministica quando il contesto
# e' testuale, invece di implorare il modello per 5 tentativi a vuoto.
_SQLI_TEXTUAL_BREAKOUT_POOL = (
    "' AND '1'='1",
    "' AND 'lab'='lab",
    "' AND 'abc'<>'xyz",
    "' AND 'qa'<'qb",
    "' AND 'test'='test",
    "' AND 'alpha'>'aaa",
    "' AND 'x1'<>'x2",
    "' AND 'prod'='prod",
    "' AND 'z'>'a",
    "' AND 'kobra'='kobra",
)

# Command injection: nomi del tipo e controllo di REALISMO del frammento shell.
# Un input di command injection si innesta in un comando gia' avviato
# (es. ping <INPUT>): deve quindi portare un'ancora di concatenazione shell
# (; | && || ` $()) seguita da un comando, altrimenti verrebbe trattato come
# semplice argomento e non "spezzerebbe" nulla. Marker innocui (id, whoami,
# echo ...) sono sufficienti per il laboratorio; niente lettura/modifica file.
_CMD_VULN_NAMES = {"cmd_injection", "command-injection", "command_injection"}
_CMD_ANCHOR_RE = re.compile(r"(?:&&|\|\||;|\||`|\$\()")
_CMD_COMMAND_WORD_RE = re.compile(r"[A-Za-z][A-Za-z0-9_-]*")

# Pool deterministico di frammenti cmd injection diversi tra loro (sotto la
# soglia di similarita') e gia' realistici: usato per la riparazione, cosi' un
# profilo non resta vuoto se il modello produce frammenti senza ancora.
_CMD_INJECTION_POOL = (
    "; id",
    "| whoami",
    "&& hostname",
    "$(id -u)",
    "`uname -a`",
    "; pwd",
    "| id -un",
    "&& echo KOBRA-CMDi",
    "; uname -r",
    "| groups",
    "$(whoami)",
    "; date",
    "&& arch",
    "| uname -m",
    "; echo kobra-marker",
    "`id`",
    "&& uptime",
    "| nproc",
    "; who",
    "$(hostname)",
    "&& printenv PATH",
    "| tty",
    "; uname -s",
    "&& date +%s",
)

# Esempi concreti conformi a SQLiValidator (niente OR, commenti --/#, ';' o WAITFOR).


@dataclass
class GeneratorAgentConfig:
    ollama_host: str = "http://localhost:11434"
    model: str = "llama3.2"
    temperature: float = 0.8
    top_p: float = 0.9
    # Retry per errori di rete, JSON o struttura del batch iniziale.
    max_retries: int = 6
    # Retry indipendenti per correggere ciascun candidato XSS/SQLi respinto.
    max_candidate_repair_attempts: int = 5
    retry_backoff_seconds: float = 2.0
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


class GeneratorAgent:
    """Genera candidati e ripara individualmente quelli XSS/SQLi respinti."""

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
    # Near-duplicate: helper condivisi dai due percorsi (XSS e SQLi).
    # Servono a intercettare quasi-copie tipo "1 AND 2=2" vs "1 AND 1=1"
    # oppure "<svg onload=alert(1)>" vs "<svg onload=alert(2)>" che
    # sfuggirebbero all'uguaglianza esatta di _find_duplicate_id.
    # ------------------------------------------------------------------



    def _xss_history_tag_counts(self, history: list[dict[str, str]]) -> Counter[str]:
        recent = history[-self.config.xss_history_tag_window:]
        return Counter(
            family
            for record in recent
            if (family := _xss_primary_tag_family(record.get("raw", ""))) != "unknown"
        )

    def _append_xss_family_context(self, messages: list[dict]) -> list[dict]:
        """Aggiunge al prompt iniziale i vincoli di diversità per tag/famiglia."""
        history = self._load_xss_generation_history()
        counts = self._xss_history_tag_counts(history)
        overrepresented = sorted(
            (family, count)
            for family, count in counts.items()
            if count >= self.config.xss_history_tag_max_count
        )
        history_text = (
            ", ".join(f"<{family}> ({count} nelle ultime {self.config.xss_history_tag_window} registrazioni)"
                      for family, count in overrepresented)
            if overrepresented else "nessuna famiglia oltre la soglia"
        )
        instruction = (
            "VINCOLO DI DIVERSITA' STRUTTURALE XSS (OBBLIGATORIO):\n"
            f"- Nel batch usa al massimo {self.config.xss_max_same_tag_per_batch} candidato/i "
            "con lo stesso tag HTML primario.\n"
            "- Varia il tag primario: non produrre più candidati basati sul medesimo elemento "
            "cambiando soltanto evento, attributo, testo o valore.\n"
            f"- Famiglie sovra-rappresentate nella cronologia recente da evitare: {history_text}.\n"
            "- La diversità va ottenuta cambiando la famiglia strutturale, non soltanto il contenuto.\n"
            "- Se non riesci a rispettare questi vincoli, non riutilizzare una famiglia già presente: "
            "segnala il limite invece di duplicare il pattern."
        )
        updated = [dict(message) for message in messages]
        updated.append({"role": "user", "content": instruction})
        return updated

    def _find_batch_tag_family_duplicate(
        self,
        candidate: PayloadCandidate,
        candidates_by_id: dict[str, PayloadCandidate],
        accepted_ids: set[str],
        *,
        excluded_id: str,
    ) -> Optional[str]:
        family = _xss_primary_tag_family(candidate.raw)
        if family == "unknown":
            return None
        for other_id in accepted_ids:
            if other_id == excluded_id or other_id not in candidates_by_id:
                continue
            other_family = _xss_primary_tag_family(candidates_by_id[other_id].raw)
            if other_family == family:
                return other_id
        return None

    def _historical_tag_family_over_limit(
        self,
        candidate: PayloadCandidate,
        history: list[dict[str, str]],
    ) -> Optional[tuple[str, int]]:
        family = _xss_primary_tag_family(candidate.raw)
        if family == "unknown":
            return None
        count = self._xss_history_tag_counts(history).get(family, 0)
        if count >= self.config.xss_history_tag_max_count:
            return family, count
        return None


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

    # ------------------------------------------------------------------
    # Cronologia persistente XSS: evita ripetizioni anche tra esecuzioni.
    # Il file è un artefatto di output, non introduce un nuovo package/agente.
    # ------------------------------------------------------------------
    def _xss_history_path(self) -> Path:
        return Path(self.config.output_dir) / self.config.xss_history_filename

    def _history_records_from_raw(self, payloads: list[str], source: str) -> list[dict[str, str]]:
        records: list[dict[str, str]] = []
        for raw in payloads:
            value = str(raw or "").strip()
            if not value:
                continue
            records.append({
                "raw": value,
                "fingerprint": _structural_fingerprint(value),
                "source": source,
            })
        return records

    def _seed_xss_history_from_report(self) -> list[dict[str, str]]:
        report_name = self.config.xss_history_seed_report
        if not report_name:
            return []
        report_path = Path(report_name)
        if not report_path.is_file():
            return []
        try:
            report_text = report_path.read_text(encoding="utf-8")
        except OSError as exc:
            logger.warning("Impossibile leggere il report precedente %s: %s", report_path, exc)
            return []

        if not re.search(r"Tipo vulnerabilita'\s*:\s*xss\b", report_text, re.IGNORECASE):
            return []

        previous_payloads: list[str] = []
        pattern = re.compile(
            r"PAYLOAD GENERATO:\s*\n(.*?)(?=\nControllo statico originale:|\nSTATO OFFUSCAMENTO:|\Z)",
            re.IGNORECASE | re.DOTALL,
        )
        for match in pattern.finditer(report_text):
            value = match.group(1).strip()
            if value and not value.startswith("<vuoto>"):
                previous_payloads.append(value)

        records = self._history_records_from_raw(previous_payloads, f"report:{report_path}")
        if records:
            logger.info(
                "Cronologia XSS inizializzata dal report precedente: %d payload importati da %s",
                len(records), report_path,
            )
        return records

    def _load_xss_generation_history(self) -> list[dict[str, str]]:
        if not self.config.xss_history_enabled:
            return []
        history_path = self._xss_history_path()
        if not history_path.exists():
            seeded = self._seed_xss_history_from_report()
            if seeded:
                self._write_xss_generation_history(seeded)
            return seeded
        try:
            data = json.loads(history_path.read_text(encoding="utf-8"))
            raw_records = data.get("payloads", []) if isinstance(data, dict) else []
            records = [
                {
                    "raw": str(item.get("raw", "")).strip(),
                    "fingerprint": str(item.get("fingerprint", "")),
                    "source": str(item.get("source", "previous-run")),
                }
                for item in raw_records
                if isinstance(item, dict) and str(item.get("raw", "")).strip()
            ]
            return records[-self.config.xss_history_max_entries:]
        except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
            logger.warning("Cronologia XSS non leggibile (%s): la inizializzo nuovamente", exc)
            return self._seed_xss_history_from_report()

    def _write_xss_generation_history(self, records: list[dict[str, str]]) -> None:
        if not self.config.xss_history_enabled:
            return
        history_path = self._xss_history_path()
        history_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": 1,
            "payloads": records[-self.config.xss_history_max_entries:],
        }
        temporary_path = history_path.with_suffix(history_path.suffix + ".tmp")
        temporary_path.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        temporary_path.replace(history_path)

    def _remember_xss_generation(self, payloads: list[PayloadCandidate]) -> None:
        if not self.config.xss_history_enabled or not payloads:
            return
        records = self._load_xss_generation_history()
        known = {
            record.get("fingerprint") or _structural_fingerprint(record.get("raw", ""))
            for record in records
        }
        for candidate in payloads:
            raw = candidate.raw.strip()
            if not raw:
                continue
            fingerprint = _structural_fingerprint(raw)
            if fingerprint in known:
                continue
            records.append({
                "raw": raw,
                "fingerprint": fingerprint,
                "source": "generated",
            })
            known.add(fingerprint)
        self._write_xss_generation_history(records)

    def _find_historical_xss_duplicate(
        self,
        candidate: PayloadCandidate,
        history: list[dict[str, str]],
    ) -> Optional[str]:
        fingerprint = _structural_fingerprint(candidate.raw)
        for index, record in enumerate(reversed(history), start=1):
            old_raw = record.get("raw", "")
            old_fingerprint = record.get("fingerprint") or _structural_fingerprint(old_raw)
            if fingerprint and fingerprint == old_fingerprint:
                return f"una generazione precedente (voce storica {len(history) - index + 1})"
            if _similarity(candidate.raw, old_raw) >= self.config.diversity_similarity_threshold:
                return f"una generazione precedente (voce storica {len(history) - index + 1})"
        return None


    # ------------------------------------------------------------------
    # XSS: validazione batch + riparazione mirata dei soli respinti.
    # ------------------------------------------------------------------
    def _repair_rejected_xss_candidates(
        self,
        *,
        result: GenerationResult,
        base_messages: list[dict],
        filter_description: Optional[str],
    ) -> GenerationResult:
        """Conserva i candidati XSS validi e ripara soltanto quelli respinti."""
        candidates_by_id = {candidate.id: candidate for candidate in result.payloads}
        original_order = [candidate.id for candidate in result.payloads]

        validation = self.payload_validator.validate_batch(result)
        issues_by_id = {
            assessment.payload_id: list(assessment.issues)
            for assessment in validation.assessments
        }
        # Il validatore lessicale condiviso non basta a riconoscere ogni tag
        # troncato: controlliamo completezza dei tag e dei valori on*= prima
        # di pianificare tecniche o passare il candidato all'Offuscatore.
        for candidate in result.payloads:
            integrity_issues = _xss_markup_integrity_issues(candidate.raw)
            if integrity_issues:
                issues_by_id.setdefault(candidate.id, []).extend(integrity_issues)
        rejected_ids = [pid for pid in original_order if issues_by_id.get(pid)]

        # Near-duplicate anche nel batch iniziale: chi e' quasi-copia di un
        # altro candidato del batch viene trattato come respinto e rigenerato.
        self._add_batch_near_duplicates(
            candidates_by_id, original_order, issues_by_id, rejected_ids,
        )

        # Limite esplicito per tag primario: due <input> non diventano distinti
        # solo perché cambiano evento, attributi o valori.
        family_owners: dict[str, list[str]] = {}
        for payload_id in original_order:
            if payload_id in rejected_ids:
                continue
            family = _xss_primary_tag_family(candidates_by_id[payload_id].raw)
            if family == "unknown":
                continue
            owners = family_owners.setdefault(family, [])
            if len(owners) >= self.config.xss_max_same_tag_per_batch:
                issues_by_id.setdefault(payload_id, []).append(
                    f"Tag/famiglia primaria <{family}> già presente in {', '.join(owners)} "
                    f"nel batch; il limite è {self.config.xss_max_same_tag_per_batch} candidato/i. "
                    "Rigenera usando un tag primario differente."
                )
                rejected_ids.append(payload_id)
            else:
                owners.append(payload_id)

        history = self._load_xss_generation_history()
        historical_payloads = [record.get("raw", "") for record in history]
        for payload_id in original_order:
            candidate = candidates_by_id[payload_id]
            historical_match = self._find_historical_xss_duplicate(candidate, history)
            if historical_match and payload_id not in rejected_ids:
                issues_by_id.setdefault(payload_id, []).append(
                    f"Payload già generato in {historical_match}; non riproporlo. "
                    "Genera una famiglia strutturalmente diversa rispetto alla cronologia."
                )
                rejected_ids.append(payload_id)
            family_limit = self._historical_tag_family_over_limit(candidate, history)
            if family_limit and payload_id not in rejected_ids:
                family, count = family_limit
                issues_by_id.setdefault(payload_id, []).append(
                    f"La famiglia HTML <{family}> è troppo ricorrente nella cronologia "
                    f"({count} occorrenze nelle ultime {self.config.xss_history_tag_window} registrazioni); "
                    "scegli un tag primario diverso."
                )
                rejected_ids.append(payload_id)

        candidate_errors = dict(getattr(result, "candidate_errors", {}) or {})

        if not rejected_ids:
            logger.info("Validazione preliminare XSS superata per tutti i candidati")
            self._remember_xss_generation(result.payloads)
            return result

        repair_raw_outputs: list[str] = [result.raw_model_output] if result.raw_model_output else []
        accepted_ids = set(original_order) - set(rejected_ids)

        for payload_id in rejected_ids:
            current_candidate = candidates_by_id[payload_id]
            current_issues = list(issues_by_id[payload_id])
            repaired = False

            # Avoid list: il candidato respinto + gli altri fratelli del batch.
            avoid_payloads: list[str] = [current_candidate.raw] + [
                c.raw for pid, c in candidates_by_id.items() if pid != payload_id
            ]
            avoid_payloads.extend(
                value for value in historical_payloads[-self.config.xss_history_prompt_limit:]
                if value
            )
            avoid_families = {
                _xss_primary_tag_family(candidates_by_id[other_id].raw)
                for other_id in accepted_ids
                if other_id in candidates_by_id and other_id != payload_id
            }
            current_family = _xss_primary_tag_family(current_candidate.raw)
            if current_family != "unknown":
                avoid_families.add(current_family)
            historical_family_counts = self._xss_history_tag_counts(history)
            avoid_families.update(
                family for family, count in historical_family_counts.items()
                if count >= self.config.xss_history_tag_max_count
            )

            logger.warning(
                "Candidato XSS respinto: id=%s; avvio riparazione mirata (%d tentativi massimi). Problemi: %s",
                payload_id, self.config.max_candidate_repair_attempts, " | ".join(current_issues),
            )

            for repair_attempt in range(1, self.config.max_candidate_repair_attempts + 1):
                repair_messages = self._build_candidate_repair_messages(
                    candidate=current_candidate,
                    issues=current_issues,
                    filter_description=filter_description,
                    repair_attempt=repair_attempt,
                    avoid_payloads=avoid_payloads,
                    avoid_families=sorted(avoid_families),
                )
                repair_seed = self._attempt_seed(f"{payload_id}::xss", repair_attempt)
                try:
                    raw_repair = self._call_ollama(repair_messages, seed=repair_seed)
                    repair_raw_outputs.append(raw_repair)
                    replacement_result = self._parse_output(
                        raw_repair, result.vuln_type, filter_description,
                    )
                    replacement = self._select_replacement_by_id(
                        replacement_result.payloads, payload_id
                    )
                    if not replacement.technique_hint:
                        replacement.technique_hint = current_candidate.technique_hint

                    assessment = self.payload_validator.validate_payload(
                        payload_id, replacement.raw, result.vuln_type,
                    )
                    integrity_issues = _xss_markup_integrity_issues(replacement.raw)
                    if integrity_issues:
                        assessment.accepted = False
                        assessment.issues.extend(integrity_issues)
                    duplicate_of = self._find_duplicate_id(
                        replacement, candidates_by_id, excluded_id=payload_id
                    )
                    structural_duplicate_of = self._find_structural_duplicate_id(
                        replacement, candidates_by_id, excluded_id=payload_id
                    )
                    near_duplicate_of = self._find_near_duplicate_id(
                        replacement, candidates_by_id, excluded_id=payload_id
                    )
                    historical_duplicate = self._find_historical_xss_duplicate(
                        replacement, history
                    )
                    family_duplicate_of = self._find_batch_tag_family_duplicate(
                        replacement, candidates_by_id, accepted_ids, excluded_id=payload_id
                    )
                    historical_family_limit = self._historical_tag_family_over_limit(
                        replacement, history
                    )
                    if duplicate_of:
                        assessment.accepted = False
                        assessment.issues.append(
                            f"Il payload e' gia' stato generato per {duplicate_of}: non riproporlo. "
                            "Genera una struttura realmente diversa mantenendo lo stesso ID."
                        )
                    elif structural_duplicate_of:
                        assessment.accepted = False
                        assessment.issues.append(
                            f"La stessa famiglia strutturale e' gia' stata generata per {structural_duplicate_of}; "
                            "non cambiare soltanto numeri, stringhe o testo, ma proponi una famiglia diversa."
                        )
                    elif near_duplicate_of:
                        assessment.accepted = False
                        assessment.issues.append(
                            f"Il payload e' troppo simile a {near_duplicate_of}; genera una struttura distinta."
                        )
                    elif historical_duplicate:
                        assessment.accepted = False
                        assessment.issues.append(
                            f"Questo payload/famiglia è già comparso in {historical_duplicate}. "
                            "Non basta cambiare il numero, la stringa o il testo: genera una struttura diversa."
                        )
                    elif family_duplicate_of:
                        replacement_family = _xss_primary_tag_family(replacement.raw)
                        assessment.accepted = False
                        assessment.issues.append(
                            f"Il tag primario <{replacement_family}> è già usato da {family_duplicate_of} "
                            "nel batch corrente; scegli una famiglia HTML non ancora usata."
                        )
                    elif historical_family_limit:
                        family, count = historical_family_limit
                        assessment.accepted = False
                        assessment.issues.append(
                            f"Il tag primario <{family}> è sovra-rappresentato nella cronologia "
                            f"({count} nelle ultime {self.config.xss_history_tag_window} registrazioni); "
                            "scegli una famiglia differente."
                        )

                    if assessment.accepted:
                        candidates_by_id[payload_id] = replacement
                        accepted_ids.add(payload_id)
                        repaired = True
                        logger.info(
                            "Candidato XSS corretto: id=%s al tentativo %d/%d",
                            payload_id, repair_attempt, self.config.max_candidate_repair_attempts,
                        )
                        break

                    if replacement.raw.strip() not in {p.strip() for p in avoid_payloads}:
                        avoid_payloads.append(replacement.raw)
                    replacement_family = _xss_primary_tag_family(replacement.raw)
                    if replacement_family != "unknown":
                        avoid_families.add(replacement_family)
                    current_candidate = replacement
                    current_issues = list(assessment.issues)
                    logger.warning(
                        "Riparazione XSS non superata: id=%s, tentativo=%d/%d, problemi=%s",
                        payload_id, repair_attempt, self.config.max_candidate_repair_attempts,
                        " | ".join(current_issues),
                    )
                except (ValueError, json.JSONDecodeError) as exc:
                    current_issues = [str(exc)]
                    logger.warning("Risposta di riparazione XSS non valida per %s: %s", payload_id, exc)
                except requests.RequestException as exc:
                    current_issues = [f"Errore temporaneo Ollama: {exc}"]
                    logger.warning("Errore Ollama durante la riparazione XSS per %s: %s", payload_id, exc)

                if repair_attempt < self.config.max_candidate_repair_attempts:
                    time.sleep(self.config.retry_backoff_seconds * repair_attempt)

            if not repaired:
                details = " | ".join(current_issues) or "problema non specificato"
                candidate_errors[payload_id] = (
                    f"Riparazione fallita dopo {self.config.max_candidate_repair_attempts} tentativi: {details}"
                )
                candidates_by_id.pop(payload_id, None)

        # Se dopo le riparazioni il batch e' rimasto sotto il conteggio atteso
        # (candidati scartati definitivamente, vedi candidate_errors sopra),
        # generiamo candidati sostitutivi con ID NUOVI per completare il
        # batch, invece di restituire silenziosamente meno payload del
        # richiesto. Il motivo dello scarto originale resta comunque
        # leggibile in candidate_errors con l'ID originale.
        expected_count = self.config.expected_payload_count
        if expected_count is not None:
            missing = expected_count - len(candidates_by_id)
            if missing > 0:
                logger.warning(
                    "Batch XSS incompleto dopo le riparazioni (%d/%d): avvio backfill per %d slot mancanti.",
                    len(candidates_by_id), expected_count, missing,
                )
                self._backfill_missing_xss_candidates(
                    candidates_by_id=candidates_by_id,
                    original_order=original_order,
                    missing=missing,
                    filter_description=filter_description,
                    history=history,
                    repair_raw_outputs=repair_raw_outputs,
                    candidate_errors=candidate_errors,
                )

        # Il controllo di diversita' sul batch INIZIALE non basta: un
        # candidato con <script>/stringa generato all'inizio puo' comunque
        # essere scartato durante le riparazioni o il backfill (duplicato,
        # markup incompleto), lasciando un batch FINALE di nuovo omogeneo
        # (solo event-handler con argomenti numerici). Qui ricontrolliamo il
        # batch davvero rimasto e, se serve, forziamo la sostituzione di un
        # candidato per recuperare la diversita' strutturale.
        if _xss_batch_diversity_issues(list(candidates_by_id.values())):
            self._enforce_xss_structural_diversity(
                candidates_by_id=candidates_by_id,
                original_order=original_order,
                filter_description=filter_description,
                history=history,
                repair_raw_outputs=repair_raw_outputs,
            )

        retained = [candidates_by_id[pid] for pid in original_order if pid in candidates_by_id]
        repaired_result = GenerationResult(
            vuln_type=result.vuln_type,
            context=result.context,
            payloads=retained,
            model=result.model,
            temperature=result.temperature,
            raw_model_output="\n\n--- RIPARAZIONI XSS MIRATE ---\n\n".join(
                output for output in repair_raw_outputs if output
            ),
            candidate_errors=candidate_errors,
        )

        self._remember_xss_generation(repaired_result.payloads)
        logger.info(
            "Validazione XSS completata: %d candidati mantenuti, %d candidati riparati",
            len(repaired_result.payloads), len(rejected_ids),
        )
        return repaired_result

    def _enforce_xss_structural_diversity(
        self,
        *,
        candidates_by_id: dict[str, PayloadCandidate],
        original_order: list[str],
        filter_description: Optional[str],
        history: list[dict[str, str]],
        repair_raw_outputs: list[str],
    ) -> None:
        """Se il batch FINALE manca ancora di <script>/stringa JS, sostituisce
        un candidato esistente con un payload che soddisfi entrambi insieme
        (es. <script>alert('KOBRA-XSS')</script>), invece di lasciare il
        batch strutturalmente omogeneo (solo event-handler, soli argomenti
        numerici) come accaduto quando il candidato diversificato iniziale
        viene scartato durante riparazioni/backfill per altri motivi.
        """
        if not candidates_by_id:
            return
        target_id = next(
            (pid for pid in reversed(original_order) if pid in candidates_by_id),
            None,
        )
        if target_id is None:
            return

        target_candidate = candidates_by_id[target_id]
        historical_payloads = [record.get("raw", "") for record in history]
        avoid_payloads = [c.raw for pid, c in candidates_by_id.items() if pid != target_id]
        avoid_payloads.extend(
            value for value in historical_payloads[-self.config.xss_history_prompt_limit:]
            if value
        )
        avoid_families = {
            _xss_primary_tag_family(c.raw)
            for pid, c in candidates_by_id.items() if pid != target_id
        }
        avoid_families.discard("unknown")

        issues = [
            "Il batch attuale non contiene ne' un elemento <script> inline ne' "
            "un argomento JavaScript tra apici: nessun candidato soddisfa "
            "questi due requisiti di diversita'. Sostituisci QUESTO candidato "
            "con un payload che usi <script> contenente un argomento testuale "
            "tra apici, ad esempio nello stile di <script>alert('KOBRA-XSS')</script>, "
            "adattato al contesto dichiarato: cosi' soddisfi entrambi i requisiti insieme."
        ]

        for attempt in range(1, self.config.max_candidate_repair_attempts + 1):
            repair_messages = self._build_candidate_repair_messages(
                candidate=target_candidate,
                issues=issues,
                filter_description=filter_description,
                repair_attempt=attempt,
                avoid_payloads=avoid_payloads,
                avoid_families=sorted(avoid_families),
            )
            seed: Optional[int] = None
            if self.config.vary_seed_per_attempt:
                seed = abs(hash(f"{target_id}::xss-diversity::{attempt}")) & 0x7FFFFFFF
            try:
                raw_out = self._call_ollama(repair_messages, seed=seed)
                repair_raw_outputs.append(raw_out)
                replacement_result = self._parse_output(raw_out, "xss", filter_description)
                replacement = self._select_replacement_by_id(replacement_result.payloads, target_id)

                assessment = self.payload_validator.validate_payload(
                    target_id, replacement.raw, "xss",
                )
                integrity_issues = _xss_markup_integrity_issues(replacement.raw)
                if integrity_issues:
                    assessment.accepted = False
                    assessment.issues.extend(integrity_issues)
                if self._find_duplicate_id(replacement, candidates_by_id, excluded_id=target_id):
                    assessment.accepted = False
                # NOTA: qui NON si applica il controllo storico anti-duplicati.
                # Lo scopo di questo slot e' garantire la copertura delle tecniche
                # di offuscamento che richiedono uno <script> inline e una stringa
                # JS (attribute-usage, template-literal, concatenation). La forma
                # canonica che le soddisfa tutte insieme (<script>alert('...')>) e'
                # per natura "comune" e quasi sempre gia' presente in cronologia:
                # applicare qui la deduplica storica bloccherebbe sistematicamente
                # l'unico payload che sblocca quelle tecniche. La novita' tra run
                # resta garantita dagli ALTRI candidati, che restano soggetti alla
                # cronologia; solo questo slot di copertura ne e' esente.

                candidate_pool = [
                    c for pid, c in candidates_by_id.items() if pid != target_id
                ] + [replacement]
                if assessment.accepted and not _xss_batch_diversity_issues(candidate_pool):
                    candidates_by_id[target_id] = replacement
                    logger.info(
                        "Diversita' strutturale XSS forzata con successo: id=%s sostituito "
                        "al tentativo %d/%d.",
                        target_id, attempt, self.config.max_candidate_repair_attempts,
                    )
                    return

                target_candidate = replacement
            except (ValueError, json.JSONDecodeError) as exc:
                logger.warning(
                    "Forzatura diversita' XSS: risposta non valida per %s, tentativo %d: %s",
                    target_id, attempt, exc,
                )
            except requests.RequestException as exc:
                logger.warning(
                    "Forzatura diversita' XSS: errore Ollama per %s, tentativo %d: %s",
                    target_id, attempt, exc,
                )

            if attempt < self.config.max_candidate_repair_attempts:
                time.sleep(self.config.retry_backoff_seconds * attempt)

        logger.warning(
            "Impossibile forzare la diversita' strutturale XSS (script/stringa) dopo %d tentativi; "
            "il batch restera' privo di attribute-usage/template-literal/concatenation per questa esecuzione.",
            self.config.max_candidate_repair_attempts,
        )

    def _backfill_missing_xss_candidates(
        self,
        *,
        candidates_by_id: dict[str, PayloadCandidate],
        original_order: list[str],
        missing: int,
        filter_description: Optional[str],
        history: list[dict[str, str]],
        repair_raw_outputs: list[str],
        candidate_errors: dict[str, str],
    ) -> None:
        """Genera candidati sostitutivi con ID nuovi per completare il batch XSS.

        Usato quando uno o piu' candidati sono stati scartati definitivamente
        (vedi candidate_errors) e il batch risulterebbe altrimenti incompleto
        rispetto a expected_payload_count. Riusa la stessa macchina di
        riparazione/validazione di _repair_rejected_xss_candidates, ma con un
        ID nuovo invece di correggere un candidato esistente, cosi' il motivo
        dello scarto originale resta leggibile nel report con l'ID originale.
        """
        existing_numbers = [
            int(match.group(1))
            for pid in original_order
            if (match := re.search(r"(\d+)$", pid))
        ]
        next_number = max(existing_numbers, default=len(original_order)) + 1

        historical_payloads = [record.get("raw", "") for record in history]
        historical_family_counts = self._xss_history_tag_counts(history)

        for _ in range(missing):
            new_id = f"p{next_number}"
            while new_id in candidates_by_id or new_id in original_order:
                next_number += 1
                new_id = f"p{next_number}"
            next_number += 1

            avoid_payloads = [c.raw for c in candidates_by_id.values()]
            avoid_payloads.extend(
                value for value in historical_payloads[-self.config.xss_history_prompt_limit:]
                if value
            )
            avoid_families = {
                _xss_primary_tag_family(c.raw) for c in candidates_by_id.values()
            }
            avoid_families.discard("unknown")
            avoid_families.update(
                family for family, count in historical_family_counts.items()
                if count >= self.config.xss_history_tag_max_count
            )

            placeholder = PayloadCandidate(id=new_id, raw="", technique_hint="")
            current_issues = [
                "SLOT VUOTO: un candidato precedente di questo batch e' stato scartato "
                "definitivamente dopo le riparazioni. Genera un payload XSS completamente "
                "nuovo (non e' una riparazione: non esiste un candidato precedente da correggere) "
                "per completare il batch al conteggio richiesto."
            ]
            accepted = False
            last_detail = "nessun tentativo valido"

            for backfill_attempt in range(1, self.config.max_candidate_repair_attempts + 1):
                repair_messages = self._build_candidate_repair_messages(
                    candidate=placeholder,
                    issues=current_issues,
                    filter_description=filter_description,
                    repair_attempt=backfill_attempt,
                    avoid_payloads=avoid_payloads,
                    avoid_families=sorted(avoid_families),
                )
                backfill_seed: Optional[int] = None
                if self.config.vary_seed_per_attempt:
                    backfill_seed = abs(hash(
                        f"{new_id}::xss-backfill::{backfill_attempt}"
                    )) & 0x7FFFFFFF
                try:
                    raw_backfill = self._call_ollama(repair_messages, seed=backfill_seed)
                    repair_raw_outputs.append(raw_backfill)
                    backfill_result = self._parse_output(raw_backfill, "xss", filter_description)
                    if not backfill_result.payloads:
                        raise ValueError("Nessun candidato restituito per il backfill")
                    candidate = backfill_result.payloads[0]
                    candidate.id = new_id

                    assessment = self.payload_validator.validate_payload(
                        new_id, candidate.raw, "xss",
                    )
                    integrity_issues = _xss_markup_integrity_issues(candidate.raw)
                    if integrity_issues:
                        assessment.accepted = False
                        assessment.issues.extend(integrity_issues)
                    duplicate_of = self._find_duplicate_id(
                        candidate, candidates_by_id, excluded_id=new_id
                    )
                    structural_duplicate_of = self._find_structural_duplicate_id(
                        candidate, candidates_by_id, excluded_id=new_id
                    )
                    near_duplicate_of = self._find_near_duplicate_id(
                        candidate, candidates_by_id, excluded_id=new_id
                    )
                    historical_duplicate = self._find_historical_xss_duplicate(candidate, history)
                    family_duplicate_of = self._find_batch_tag_family_duplicate(
                        candidate, candidates_by_id, set(candidates_by_id.keys()), excluded_id=new_id
                    )
                    historical_family_limit = self._historical_tag_family_over_limit(candidate, history)

                    if duplicate_of:
                        assessment.accepted = False
                        assessment.issues.append(
                            f"Il payload e' gia' stato generato per {duplicate_of}: non riproporlo."
                        )
                    elif structural_duplicate_of:
                        assessment.accepted = False
                        assessment.issues.append(
                            f"La stessa famiglia strutturale e' gia' stata generata per {structural_duplicate_of}."
                        )
                    elif near_duplicate_of:
                        assessment.accepted = False
                        assessment.issues.append(
                            f"Il payload e' troppo simile a {near_duplicate_of}."
                        )
                    elif historical_duplicate:
                        assessment.accepted = False
                        assessment.issues.append(
                            f"Questo payload/famiglia e' gia' comparso in {historical_duplicate}."
                        )
                    elif family_duplicate_of:
                        replacement_family = _xss_primary_tag_family(candidate.raw)
                        assessment.accepted = False
                        assessment.issues.append(
                            f"Il tag primario <{replacement_family}> e' gia' usato da {family_duplicate_of} nel batch."
                        )
                    elif historical_family_limit:
                        family, count = historical_family_limit
                        assessment.accepted = False
                        assessment.issues.append(
                            f"Il tag primario <{family}> e' sovra-rappresentato nella cronologia "
                            f"({count} nelle ultime {self.config.xss_history_tag_window} registrazioni)."
                        )

                    if assessment.accepted:
                        candidates_by_id[new_id] = candidate
                        original_order.append(new_id)
                        accepted = True
                        logger.info(
                            "Backfill XSS riuscito: nuovo id=%s al tentativo %d/%d (slot mancante colmato).",
                            new_id, backfill_attempt, self.config.max_candidate_repair_attempts,
                        )
                        break

                    if candidate.raw.strip() not in {p.strip() for p in avoid_payloads}:
                        avoid_payloads.append(candidate.raw)
                    candidate_family = _xss_primary_tag_family(candidate.raw)
                    if candidate_family != "unknown":
                        avoid_families.add(candidate_family)
                    placeholder = candidate
                    current_issues = list(assessment.issues)
                    last_detail = " | ".join(current_issues) or "problema non specificato"
                    logger.warning(
                        "Backfill XSS non superato: id=%s, tentativo=%d/%d, problemi=%s",
                        new_id, backfill_attempt, self.config.max_candidate_repair_attempts, last_detail,
                    )
                except (ValueError, json.JSONDecodeError) as exc:
                    current_issues = [str(exc)]
                    last_detail = str(exc)
                    logger.warning("Backfill XSS: risposta non valida per %s: %s", new_id, exc)
                except requests.RequestException as exc:
                    current_issues = [f"Errore temporaneo Ollama: {exc}"]
                    last_detail = str(exc)
                    logger.warning("Backfill XSS: errore Ollama per %s: %s", new_id, exc)

                if backfill_attempt < self.config.max_candidate_repair_attempts:
                    time.sleep(self.config.retry_backoff_seconds * backfill_attempt)

            if not accepted:
                candidate_errors[new_id] = (
                    f"Backfill fallito dopo {self.config.max_candidate_repair_attempts} tentativi: {last_detail}"
                )
                logger.error(
                    "Backfill XSS non riuscito per lo slot %s: il batch restera' incompleto per questo slot.",
                    new_id,
                )

    def _build_candidate_repair_messages(
        self,
        *,
        candidate: PayloadCandidate,
        issues: list[str],
        filter_description: Optional[str],
        repair_attempt: int,
        avoid_payloads: Optional[list[str]] = None,
        avoid_families: Optional[list[str]] = None,
    ) -> list[dict]:
        system_prompt = (
            "Sei un assistente che supporta test di sicurezza in un laboratorio "
            "locale autorizzato. Non eseguire query ne' inviare richieste a sistemi."
        )
        issue_text = "\n".join(f"- {issue}" for issue in issues) or "- candidato non plausibile"

        examples = _pick_repair_examples(
            _XSS_REPAIR_EXAMPLE_VARIANTS, candidate.id, repair_attempt
        )

        avoid_block = ""
        if avoid_payloads:
            unique = list(dict.fromkeys(
                p.strip() for p in avoid_payloads if p and p.strip()
            ))
            if unique:
                avoid_block = (
                    "PAYLOAD GIA' GENERATI IN QUESTA O IN ESECUZIONI PRECEDENTI, "
                    "OPPURE GIA' SCARTATI — NON riproporli ne' variarli solo nei numeri, "
                    "nelle stringhe o in una lettera:\n"
                    + "\n".join(f"- {p}" for p in unique[-self.config.xss_history_prompt_limit:])
                    + "\nLa cronologia è vincolante: scegli una famiglia strutturalmente diversa "
                      "e non riciclare nessuno dei pattern elencati.\n\n"
                )

        family_block = ""
        if avoid_families:
            family_names = ", ".join(f"<{name}>" for name in sorted(set(avoid_families)))
            family_block = (
                "FAMIGLIE HTML DA EVITARE IN QUESTA RIPARAZIONE: " + family_names + ".\n"
                "Scegli un tag primario diverso da tutte le famiglie elencate. "
                "Non riutilizzare <input> cambiando soltanto evento o attributi.\n\n"
            )

        user_prompt = f"""ATTENZIONE: questa NON e' una richiesta di generare un nuovo batch di candidati.
Devi restituire ESATTAMENTE UN elemento, con l'ID esistente indicato sotto - non
rinumerare, non aggiungere altri ID, non riprodurre un array di più elementi.

RIPARAZIONE MIRATA XSS {repair_attempt}

ID da mantenere esattamente: {candidate.id}
Descrizione del filtro/contesto applicativo: {filter_description or 'non specificato'}
Candidato respinto:
{candidate.raw}

ERRORI RILEVATI DAL VALIDATORE:
{issue_text}

{examples}

{family_block}{avoid_block}{XSS_GENERATION_RULES}

ISTRUZIONI:
- La nuova proposta deve correggere gli errori elencati e restare coerente con il contesto di test originario.
- DEVE essere STRUTTURALMENTE DIVERSA dal candidato respinto e dagli esempi: cambia tag HTML, evento o tecnica, non solo una lettera o un numero.
- Non essere una semplice stringa di testo o un markup che non rappresenta un candidato XSS nel contesto indicato.
- Non inventare una soluzione se non riesci a correggerla: segnala il limite invece.
- Mantieni lo stesso ID e conserva technique_hint quando ancora valido.

Restituisci ESCLUSIVAMENTE questo JSON, con 'payloads' contenente ESATTAMENTE un elemento
(non un array con più voci):
{{"payloads": [{{"id": "{candidate.id}", "raw": "valore corretto", "technique_hint": "..."}}]}}
Non aggiungere testo fuori dal JSON.
""".strip()

        return [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ]

    # ------------------------------------------------------------------
    # SQLi: stessa forma di sopra (valida batch, ripara i soli respinti).
    # ------------------------------------------------------------------
    @staticmethod
    def _sqli_realism_issues(
        raw: str,
        context_hint: str = "",
        textual_context: bool = False,
    ) -> list[str]:
        """Respinge i frammenti SQLi che non sono iniezioni realistiche.

        Non basta che il SQLiValidator trovi una struttura: un input deve
        agganciarsi a un punto di inserimento reale. Qui si scartano i casi che
        il modello produce quando "svicola": frammenti che iniziano con un
        connettore sospeso (" AND 1=1"), senza apice di breakout ne' valore
        davanti, o che iniziano con uno spazio presupponendo un valore gia'
        presente. Gli ID respinti qui rientrano nel ciclo di riparazione SQLi,
        esattamente come i controlli di diversita' per l'XSS.
        """
        text = str(raw or "")
        if not text.strip():
            return ["Frammento SQLi vuoto o non testuale."]

        issues: list[str] = []
        # Caratteri spuri: parentesi graffe non fanno parte di SQL in questi
        # frammenti di test (sono un artefatto del modello, es. "' AND '1'='1}").
        if re.search(r"[{}]", text):
            issues.append(
                "Il frammento contiene caratteri spuri ({ o }) che non fanno parte di SQL "
                "valido: sono un artefatto da rimuovere (es. \"' AND '1'='1}\" va corretto "
                "in \"' AND '1'='1\")."
            )
        if _SQLI_LEADING_CONNECTOR_RE.match(text):
            issues.append(
                "Il frammento inizia con un connettore (AND/OR/WHERE/...) senza un valore o "
                "un apice di breakout davanti: in una query reale (es. WHERE campo = <input>) "
                "diventerebbe sintatticamente rotto. Inizia con un apice di breakout (') per un "
                "campo testuale, oppure con un valore plausibile seguito da AND (es. 5 AND 1=1)."
            )
        elif not _SQLI_VALUE_START_RE.match(text):
            issues.append(
                "Il frammento non inizia ne' con un apice di breakout (') ne' con un valore "
                "riconoscibile (numero o identificatore): non si aggancia a un punto di "
                "inserimento reale."
            )
        if text[:1].isspace():
            issues.append(
                "Il frammento inizia con uno spazio: presuppone un valore gia' presente prima "
                "dell'input. Fornisci un frammento autosufficiente: breakout con apice (es. "
                "' AND '1'='1) oppure valore + condizione (es. 5 AND 1=1)."
            )
        # Deve esserci un VERO aggancio di iniezione: o un apice di breakout a
        # inizio frammento (chiude la stringa della query esterna), o un
        # connettore AND/OR che lega un valore a una condizione di controllo.
        # Un confronto isolato (es. "1>1", "1=1") non e' un'iniezione: in
        # WHERE campo = <input> diventerebbe "campo = 1>1", privo di senso.
        starts_with_quote = text.lstrip()[:1] in ("'", '"')
        has_boolean_connector = re.search(r"\b(and|or)\b", text, re.IGNORECASE) is not None
        if not starts_with_quote and not has_boolean_connector:
            issues.append(
                "Il frammento non si aggancia a un'iniezione reale: manca sia un apice di "
                "breakout (') a inizio frammento sia un connettore AND che leghi un valore a "
                "una condizione di controllo. Un confronto isolato come 1>1 o 1=1 non e' un "
                "test di iniezione valido: usa ' AND '1'='1 (campo testuale) oppure 5 AND 1=1 "
                "(campo numerico)."
            )

        # Coerenza contesto <-> payload. Un campo TESTUALE (o un login, dove
        # username/password sono testuali) finisce tra apici nella query:
        # l'input deve iniziare con un breakout di apice, altrimenti un payload
        # numerico non quotato non si innesterebbe. Un campo NUMERICO non deve
        # iniziare con un apice.
        hint = (context_hint or "").lower()
        hint_textual = any(k in hint for k in ("testual", "apici", "apice", "quot", "string", "stringa"))
        hint_numeric = any(k in hint for k in ("numeric", "numerico", "intero", "cifr"))
        needs_quote = textual_context or hint_textual
        if needs_quote and not starts_with_quote:
            issues.append(
                "Contesto testuale/login: l'input finisce in un campo tra apici "
                "(WHERE campo = '<input>'), quindi deve iniziare con un breakout di apice ('). "
                "Un payload numerico non quotato non si inietterebbe in un campo testuale. "
                "Usa es. ' AND '1'='1."
            )
        elif hint_numeric and not textual_context and starts_with_quote:
            issues.append(
                "Il context_hint indica un campo numerico ma il frammento inizia con un apice: "
                "incoerente. Per un campo numerico usa es. 5 AND 1=1 (senza apice iniziale)."
            )
        return issues

    def _sqli_batch_issues(
        self,
        payloads: list[PayloadCandidate],
        dbms: str = "unknown",
        filter_description: Optional[str] = None,
    ) -> dict[str, list[str]]:
        """Usa SQLiValidator + controllo di realismo; errori indicizzati per ID."""
        validation = self.sqli_validator.validate_batch(payloads, dbms=dbms)
        issues_by_id = {
            assessment.payload_id: list(assessment.issues)
            for assessment in validation.assessments
        }
        # Contesto testuale/login: username e password sono campi testuali, quindi
        # l'input va tra apici e i payload devono usare un breakout di apice.
        textual_context = bool(re.search(
            r"login|autentic|credenzial|user|utente|password|email|nome",
            filter_description or "",
            re.IGNORECASE,
        ))
        # Enforcement di realismo (stessa struttura dell'XSS): un candidato non
        # realistico o incoerente col contesto viene respinto e quindi rigenerato.
        for candidate in payloads:
            realism = self._sqli_realism_issues(
                candidate.raw, candidate.context_hint, textual_context
            )
            if realism:
                issues_by_id.setdefault(candidate.id, []).extend(realism)
        return issues_by_id

    def _deterministic_textual_breakout(
        self,
        payload_id: str,
        current_candidate: PayloadCandidate,
        candidates_by_id: dict[str, PayloadCandidate],
        dbms: str,
    ) -> Optional[PayloadCandidate]:
        """Sintetizza un breakout testuale valido e distinto dal pool.

        In contesto login il modello non converge su un breakout: invece di
        sprecare i tentativi di riparazione, scegliamo noi dal pool il primo
        frammento che non sia duplicato/quasi-duplicato di un altro candidato
        del profilo. Tutti i frammenti del pool sono gia' validi; qui serve solo
        garantire la distinzione (cosi' ogni DBMS ottiene payload diversi e
        l'offuscatore non li scarta come copie).
        """
        # Rotazione per-DBMS: ogni profilo parte da un punto diverso del pool,
        # cosi' i DBMS non mostrano tutti la stessa lista nello stesso ordine.
        pool = _SQLI_TEXTUAL_BREAKOUT_POOL
        offset = abs(hash(dbms)) % len(pool)
        rotated = pool[offset:] + pool[:offset]
        for raw in rotated:
            replacement = PayloadCandidate(
                id=payload_id,
                raw=raw,
                technique_hint=current_candidate.technique_hint,
                dbms=dbms,
                context_hint="campo testuale tra apici singoli",
            )
            if self._find_duplicate_id(replacement, candidates_by_id, excluded_id=payload_id):
                continue
            if self._find_near_duplicate_id(replacement, candidates_by_id, excluded_id=payload_id):
                continue
            # Sicurezza: confermiamo validatore + realismo anche qui.
            if self.sqli_validator.validate_payload(
                replacement.id, replacement.raw, dbms=dbms,
                context_hint=replacement.context_hint,
            ).issues:
                continue
            if self._sqli_realism_issues(replacement.raw, replacement.context_hint, True):
                continue
            return replacement
        return None

    def _repair_rejected_sqli_candidates(
        self,
        *,
        result: GenerationResult,
        base_messages: list[dict],
        filter_description: Optional[str],
        dbms: str = "unknown",
    ) -> GenerationResult:
        """Ripara singolarmente i respinti; un errore non annulla il profilo DBMS."""
        candidates_by_id = {candidate.id: candidate for candidate in result.payloads}
        original_order = [candidate.id for candidate in result.payloads]
        issues_by_id = self._sqli_batch_issues(result.payloads, dbms=dbms, filter_description=filter_description)
        rejected_ids = [pid for pid in original_order if issues_by_id.get(pid)]

        # Near-duplicate anche nel batch iniziale (stesso principio dell'XSS).
        self._add_batch_near_duplicates(
            candidates_by_id, original_order, issues_by_id, rejected_ids,
        )

        candidate_errors = dict(getattr(result, "candidate_errors", {}) or {})
        repair_raw_outputs: list[str] = [result.raw_model_output] if result.raw_model_output else []

        # Stesso rilevamento usato in _sqli_batch_issues: un login ha campi
        # testuali, quindi i respinti vanno riparati con un breakout di apice.
        textual_context = bool(re.search(
            r"login|autentic|credenzial|user|utente|password|email|nome",
            filter_description or "",
            re.IGNORECASE,
        ))

        for payload_id in rejected_ids:
            current_candidate = candidates_by_id[payload_id]
            current_issues = list(issues_by_id[payload_id])
            repaired = False

            # Riparazione deterministica per contesto testuale/login: il modello
            # non converge su un breakout, quindi lo sintetizziamo dal pool.
            if textual_context:
                coerced = self._deterministic_textual_breakout(
                    payload_id, current_candidate, candidates_by_id, dbms
                )
                if coerced is not None:
                    candidates_by_id[payload_id] = coerced
                    logger.info(
                        "Candidato SQLi riparato in modo deterministico (breakout testuale): id=%s",
                        payload_id,
                    )
                    continue

            avoid_payloads: list[str] = [current_candidate.raw] + [
                c.raw for pid, c in candidates_by_id.items() if pid != payload_id
            ]

            logger.warning(
                "Candidato SQLi respinto: id=%s; avvio riparazione mirata (%d tentativi massimi). Problemi: %s",
                payload_id, self.config.max_candidate_repair_attempts, " | ".join(current_issues),
            )

            for repair_attempt in range(1, self.config.max_candidate_repair_attempts + 1):
                repair_messages = self._build_sqli_candidate_repair_messages(
                    candidate=current_candidate,
                    issues=current_issues,
                    filter_description=filter_description,
                    repair_attempt=repair_attempt,
                    avoid_payloads=avoid_payloads,
                )
                repair_seed = self._attempt_seed(f"{payload_id}::sqli::{dbms}", repair_attempt)
                try:
                    raw_repair = self._call_ollama(repair_messages, seed=repair_seed)
                    repair_raw_outputs.append(raw_repair)
                    replacement_result = self._parse_output(
                        raw_repair, result.vuln_type, filter_description, dbms=dbms
                    )
                    replacement = self._select_replacement_by_id(
                        replacement_result.payloads, payload_id
                    )
                    replacement.dbms = dbms
                    if not replacement.technique_hint:
                        replacement.technique_hint = current_candidate.technique_hint
                    if not replacement.context_hint:
                        replacement.context_hint = current_candidate.context_hint

                    replacement_issues = self.sqli_validator.validate_payload(
                        replacement.id, replacement.raw, dbms=dbms,
                        context_hint=replacement.context_hint,
                    ).issues
                    duplicate_of = self._find_duplicate_id(
                        replacement, candidates_by_id, excluded_id=payload_id
                    )
                    near_duplicate_of = self._find_near_duplicate_id(
                        replacement, candidates_by_id, excluded_id=payload_id
                    )
                    if duplicate_of:
                        replacement_issues.append(
                            f"Candidato duplicato rispetto a {duplicate_of}; serve una struttura distinta."
                        )
                    elif near_duplicate_of:
                        replacement_issues.append(
                            f"Candidato troppo simile a {near_duplicate_of}; "
                            "cambia letterale, operatore (=, <, >, <=, >=, <>, LIKE) o contesto."
                        )

                    if not replacement_issues:
                        candidates_by_id[payload_id] = replacement
                        repaired = True
                        logger.info("Candidato SQLi corretto: id=%s al tentativo %d", payload_id, repair_attempt)
                        break

                    if replacement.raw.strip() not in {p.strip() for p in avoid_payloads}:
                        avoid_payloads.append(replacement.raw)
                    current_candidate = replacement
                    current_issues = replacement_issues
                    logger.warning(
                        "Riparazione SQLi non superata: id=%s, tentativo=%d/%d: %s",
                        payload_id, repair_attempt, self.config.max_candidate_repair_attempts,
                        " | ".join(current_issues),
                    )
                except (ValueError, json.JSONDecodeError) as exc:
                    current_issues = [str(exc)]
                    logger.warning("Risposta di riparazione SQLi non valida per %s: %s", payload_id, exc)
                except requests.RequestException as exc:
                    current_issues = [f"Errore temporaneo Ollama: {exc}"]
                    logger.warning("Errore Ollama durante la riparazione SQLi per %s: %s", payload_id, exc)

                if repair_attempt < self.config.max_candidate_repair_attempts:
                    time.sleep(self.config.retry_backoff_seconds * repair_attempt)

            if not repaired:
                details = " | ".join(current_issues) or "problema non specificato"
                candidate_errors[payload_id] = (
                    f"Riparazione fallita dopo {self.config.max_candidate_repair_attempts} tentativi: {details}"
                )
                candidates_by_id.pop(payload_id, None)

        retained = [candidates_by_id[pid] for pid in original_order if pid in candidates_by_id]
        repaired_result = GenerationResult(
            vuln_type=result.vuln_type, context=result.context, payloads=retained,
            model=result.model, temperature=result.temperature,
            raw_model_output="\n\n--- RIPARAZIONI SQLi MIRATE ---\n\n".join(repair_raw_outputs),
            dbms=dbms, dbms_errors=dict(getattr(result, "dbms_errors", {}) or {}),
            candidate_errors=candidate_errors,
        )

        final_issues = self._sqli_batch_issues(repaired_result.payloads, dbms=dbms, filter_description=filter_description)
        for failed_id, issues in list(final_issues.items()):
            if issues:
                candidate_errors[failed_id] = "Validazione finale fallita: " + " | ".join(issues)
                repaired_result.payloads = [p for p in repaired_result.payloads if p.id != failed_id]
        repaired_result.candidate_errors = candidate_errors

        logger.info(
            "Validazione SQLi completata per %s: %d candidati mantenuti, %d errori individuali",
            dbms, len(repaired_result.payloads), len(candidate_errors),
        )
        return repaired_result

    # ------------------------------------------------------------------
    # Command injection: realismo + riparazione (stessa struttura di SQLi).
    # L'offuscamento cmd e' deterministico, quindi anche la riparazione lo e':
    # i frammenti senza ancora vengono sostituiti da un pool gia' realistico.
    # ------------------------------------------------------------------
    @staticmethod
    def _cmd_realism_issues(raw: str) -> list[str]:
        """Respinge i frammenti cmd injection che non sono iniezioni realistiche."""
        text = str(raw or "")
        if not text.strip():
            return ["Frammento command injection vuoto o non testuale."]

        issues: list[str] = []
        if re.search(r"[{}]", text):
            issues.append(
                "Il frammento contiene caratteri spuri ({ o }) estranei a un comando "
                "shell semplice: sono un artefatto da rimuovere."
            )
        # Artefatto tipico del modello: doppio dollaro. In shell $$ e' il PID,
        # quindi $$(cmd) NON e' una command substitution ed e' un errore di
        # sintassi. Va rifiutato e rigenerato.
        if "$$" in text:
            issues.append(
                "Il frammento contiene '$$' (in shell e' il PID, non una command "
                "substitution): $$(cmd) e' malformato. Usa $(cmd) con un solo dollaro."
            )
        # Delimitatori di sostituzione sbilanciati.
        if text.count("$(") != text.count(")") and text.count("$(") > 0:
            issues.append(
                "Command substitution sbilanciata: il numero di '$(' non corrisponde "
                "a quello di ')'."
            )
        if text.count("`") % 2:
            issues.append("Backtick di command substitution non bilanciati.")
        # Deve esistere un'ancora di concatenazione: senza di essa l'input finisce
        # come semplice argomento del comando ospite (es. ping <input>) e non
        # esegue nulla di nuovo.
        if not _CMD_ANCHOR_RE.search(text):
            issues.append(
                "Il frammento non contiene un'ancora di concatenazione shell "
                "(; | && || ` $()): in un comando reale (es. ping <input>) sarebbe "
                "trattato come argomento e non eseguirebbe un comando separato. "
                "Usa es. '; id' oppure '| whoami'."
            )
        # Oltre all'ancora serve un comando vero e proprio (una parola).
        without_anchor = _CMD_ANCHOR_RE.sub(" ", text)
        without_anchor = without_anchor.replace(")", " ")
        if not _CMD_COMMAND_WORD_RE.search(without_anchor):
            issues.append(
                "Dopo l'ancora manca un comando da eseguire: fornisci un comando "
                "innocuo di verifica (es. id, whoami, echo marker)."
            )
        return issues

    def _cmd_batch_issues(self, payloads: list[PayloadCandidate]) -> dict[str, list[str]]:
        """Enforcement di realismo per command injection, indicizzato per ID."""
        issues_by_id: dict[str, list[str]] = {}
        for candidate in payloads:
            realism = self._cmd_realism_issues(candidate.raw)
            if realism:
                issues_by_id[candidate.id] = realism
        return issues_by_id

    def _deterministic_cmd_breakout(
        self,
        payload_id: str,
        current_candidate: PayloadCandidate,
        candidates_by_id: dict[str, PayloadCandidate],
    ) -> Optional[PayloadCandidate]:
        """Sintetizza un frammento cmd realistico e distinto dal pool.

        L'ordine del pool e' mescolato (deterministico solo se config.seed e'
        impostato), cosi' run diverse ottengono frammenti diversi invece di
        pescare sempre i primi in ordine fisso.
        """
        pool = list(_CMD_INJECTION_POOL)
        random.Random(self.config.seed).shuffle(pool) if self.config.seed is not None else random.shuffle(pool)
        for raw in pool:
            replacement = PayloadCandidate(
                id=payload_id,
                raw=raw,
                technique_hint=current_candidate.technique_hint,
                context_hint="iniezione in comando shell",
            )
            if self._find_duplicate_id(replacement, candidates_by_id, excluded_id=payload_id):
                continue
            if self._find_near_duplicate_id(replacement, candidates_by_id, excluded_id=payload_id):
                continue
            if self._cmd_realism_issues(replacement.raw):
                continue
            return replacement
        return None

    def _repair_rejected_cmd_candidates(
        self,
        *,
        result: GenerationResult,
        base_messages: list[dict],
        filter_description: Optional[str],
    ) -> GenerationResult:
        """Ripara i frammenti cmd non realistici con il pool deterministico."""
        candidates_by_id = {candidate.id: candidate for candidate in result.payloads}
        original_order = [candidate.id for candidate in result.payloads]
        issues_by_id = self._cmd_batch_issues(result.payloads)
        rejected_ids = [pid for pid in original_order if issues_by_id.get(pid)]

        # Near-duplicate nel batch iniziale (come per SQLi/XSS).
        self._add_batch_near_duplicates(
            candidates_by_id, original_order, issues_by_id, rejected_ids,
        )

        candidate_errors = dict(getattr(result, "candidate_errors", {}) or {})
        for payload_id in rejected_ids:
            current_candidate = candidates_by_id[payload_id]
            coerced = self._deterministic_cmd_breakout(
                payload_id, current_candidate, candidates_by_id
            )
            if coerced is not None:
                candidates_by_id[payload_id] = coerced
                logger.info(
                    "Candidato cmd injection riparato in modo deterministico: id=%s", payload_id,
                )
                continue
            details = " | ".join(issues_by_id.get(payload_id, [])) or "problema non specificato"
            candidate_errors[payload_id] = f"Riparazione cmd fallita: {details}"
            candidates_by_id.pop(payload_id, None)

        retained = [candidates_by_id[pid] for pid in original_order if pid in candidates_by_id]
        repaired_result = GenerationResult(
            vuln_type=result.vuln_type, context=result.context, payloads=retained,
            model=result.model, temperature=result.temperature,
            raw_model_output=result.raw_model_output,
            dbms=getattr(result, "dbms", "unknown"),
            dbms_errors=dict(getattr(result, "dbms_errors", {}) or {}),
            candidate_errors=candidate_errors,
        )

        final_issues = self._cmd_batch_issues(repaired_result.payloads)
        for failed_id, issues in list(final_issues.items()):
            if issues:
                candidate_errors[failed_id] = "Validazione finale fallita: " + " | ".join(issues)
                repaired_result.payloads = [p for p in repaired_result.payloads if p.id != failed_id]
        repaired_result.candidate_errors = candidate_errors

        logger.info(
            "Validazione cmd injection completata: %d candidati mantenuti, %d errori",
            len(repaired_result.payloads), len(candidate_errors),
        )
        return repaired_result

    def _build_sqli_candidate_repair_messages(
        self,
        *,
        candidate: PayloadCandidate,
        issues: list[str],
        filter_description: Optional[str],
        repair_attempt: int,
        avoid_payloads: Optional[list[str]] = None,
    ) -> list[dict]:
        """Costruisce feedback SQLi mirato senza assumere una query fissa."""
        system_prompt = "Assistente per test SQL non distruttivi in un laboratorio autorizzato."
        issue_text = "\n".join(f"- {issue}" for issue in issues) or "- candidato non valido"

        examples = _pick_repair_examples(
            _SQLI_REPAIR_EXAMPLE_VARIANTS, candidate.id, repair_attempt
        )

        avoid_block = ""
        if avoid_payloads:
            unique = list(dict.fromkeys(
                p.strip() for p in avoid_payloads if p and p.strip()
            ))
            if unique:
                avoid_block = (
                    "PAYLOAD GIA' GENERATI, USATI O SCARTATI — NON riproporli ne' variarli solo "
                    "nei numeri:\n"
                    + "\n".join(f"- {p}" for p in unique[-8:])
                    + "\nCambia struttura: letterale diverso, operatore diverso "
                      "(<, >, <=, >=, <>, LIKE) o contesto diverso.\n\n"
                )

        user_prompt = f"""ATTENZIONE: questa NON e' una richiesta di generare un nuovo batch di candidati.
Devi restituire ESATTAMENTE UN elemento, con l'ID esistente indicato sotto - non
rinumerare, non aggiungere altri ID, non riprodurre un array di più elementi.

RIPARAZIONE MIRATA SQLi {repair_attempt}

ID da mantenere esattamente: {candidate.id}
DBMS/dialetto di destinazione: {candidate.dbms or 'unknown'}
Contesto applicativo dichiarato nel task originale: {filter_description or 'non specificato'}
Contesto SQL specifico di questo candidato: {candidate.context_hint or 'non specificato'}
Valore raw da correggere:
{candidate.raw}

ERRORI RILEVATI DAL VALIDATORE:
{issue_text}

{examples}

{avoid_block}ISTRUZIONI:
- Correggi gli errori riportati senza inventare una query applicativa che non è stata fornita.
- Mantieni il dialetto DBMS indicato e non mescolare sintassi di altri motori.
- Non presumere che il valore sia inserito in una stringa tra apici o in un campo numerico, a meno che il contesto dichiarato lo specifichi.
- Restituisci un frammento di input completo per il context_hint dichiarato; se il contesto resta sconosciuto, indica questo limite nel context_hint.
- La variante DEVE essere STRUTTURALMENTE DIVERSA dal raw respinto: letterale diverso, operatore diverso (=, <, >, <=, >=, <>, LIKE) o contesto diverso. Non limitarti a cambiare un numero.
- Non usare OR, commenti (--, /*, #), istruzioni multiple, comandi che modificano dati/schema, accesso a file, esecuzione di comandi o lettura di dati riservati.
- Mantieni lo stesso ID e conserva technique_hint quando ancora valido.

Restituisci ESCLUSIVAMENTE questo JSON, con 'payloads' contenente ESATTAMENTE un elemento
(non un array con più voci):
{{"payloads": [{{"id": "{candidate.id}", "raw": "valore corretto", "technique_hint": "...", "context_hint": "..."}}]}}
Non aggiungere testo fuori dal JSON.
""".strip()

        return [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ]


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