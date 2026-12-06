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

logger = logging.getLogger(__name__)

# Parole chiave SQL che modificano o cancellano dati/schema: non ammesse nei
# payload generati per questo progetto, indipendentemente da cosa chiede il
# prompt o da cosa il modello decide di generare. Il confine \b evita falsi
# positivi su parole che le contengono come sottostringa (es. "updated_at").
_DESTRUCTIVE_SQL_RE = re.compile(
    r"\b(drop|delete|truncate|alter|insert|update)\b", re.IGNORECASE
)

_SQLI_VULN_NAMES = {"sqli", "sql-injection", "sql_injection"}

# Il contesto SQLi fissato nel prompt è:
# SELECT * FROM articoli WHERE id = 'INPUT'
# L'apice di apertura è già presente PRIMA di INPUT. Il valore sostitutivo
# deve quindi iniziare con il contenuto del campo, non con un altro apice.
# La validazione controlla poi la query ricostruita e resta euristica.
_SQLI_TOKEN_RE = re.compile(
    r"[A-Za-z_][A-Za-z0-9_$]*|\d+(?:\.\d+)?|<=|>=|<>|!=|[;=<>()+*/%,.-]"
)
_SQLI_BOOLEAN_OPERATORS = {"AND", "OR"}


def _strip_sql_strings_and_comments(source: str) -> tuple[str, Optional[str], bool]:
    """Sostituisce le stringhe con un segnaposto e rimuove i commenti.

    Il segnaposto SQL_LITERAL permette al controllo successivo di riconoscere
    una stringa come operando senza scambiarne il contenuto per codice SQL.
    È uno scanner lessicale conservativo, non un parser SQL completo.
    """
    output: list[str] = []
    state = "code"
    index = 0
    length = len(source)

    while index < length:
        char = source[index]
        next_char = source[index + 1] if index + 1 < length else ""

        if state == "code":
            if source.startswith("/*", index):
                state = "block_comment"
                output.append(" ")
                index += 2
            elif source.startswith("--", index) and (
                index + 2 == length or source[index + 2].isspace()
            ):
                state = "line_comment"
                output.append(" ")
                index += 2
            elif char == "#":
                state = "line_comment"
                output.append(" ")
                index += 1
            elif char == "'":
                state = "single_quote"
                output.append(" SQL_LITERAL ")
                index += 1
            elif char == '"':
                state = "double_quote"
                output.append(" SQL_QUOTED ")
                index += 1
            elif char == "`":
                state = "backtick"
                output.append(" SQL_QUOTED ")
                index += 1
            else:
                output.append(char)
                index += 1

        elif state == "single_quote":
            if char == "\\" and next_char:
                index += 2
            elif char == "'":
                if next_char == "'":
                    index += 2  # apice raddoppiato dentro una stringa SQL
                else:
                    state = "code"
                    index += 1
            else:
                index += 1

        elif state == "double_quote":
            if char == "\\" and next_char:
                index += 2
            elif char == '"':
                if next_char == '"':
                    index += 2
                else:
                    state = "code"
                    index += 1
            else:
                index += 1

        elif state == "backtick":
            if char == "`":
                if next_char == "`":
                    index += 2
                else:
                    state = "code"
                    index += 1
            else:
                index += 1

        elif state == "block_comment":
            if source.startswith("*/", index):
                state = "code"
                index += 2
            else:
                index += 1

        elif state == "line_comment":
            if char in "\r\n":
                state = "code"
                output.append(" ")
            index += 1

    if state in {"single_quote", "double_quote", "backtick", "block_comment"}:
        return "".join(output), f"frammento SQL non chiuso (stato finale: {state})", False

    return "".join(output), None, state == "line_comment"


def _sqli_candidate_issues(value: str) -> list[str]:
    """Controlla la forma del valore inserito nel contesto SQL del prompt.

    Il contesto applicativo contiene già l'apice che apre il valore INPUT.
    Per questo motivo il candidato non deve aggiungere un altro apice come
    primo carattere: deve essere analizzato dopo averlo inserito nella query
    completa. Il controllo è euristico, non un parser SQL né una prova di
    vulnerabilità.
    """
    # Non usare strip(): lo spazio finale può essere significativo per il
    # riconoscimento del commento SQL di riga (-- seguito da whitespace).
    candidate = value.lstrip()
    if not candidate.strip():
        return ["Payload SQLi vuoto."]

    if candidate.startswith("'"):
        return [
            "Il candidato aggiunge un apice all'inizio, ma il contesto contiene "
            "già l'apice di apertura prima di INPUT. Il valore raw deve iniziare "
            "all'interno della stringa; l'eventuale chiusura va collocata dopo "
            "il contenuto del valore."
        ]

    destructive_match = _DESTRUCTIVE_SQL_RE.search(candidate)
    issues: list[str] = []
    if destructive_match:
        issues.append(
            "contiene una parola chiave SQL non ammessa per i test non distruttivi: "
            f"{destructive_match.group(0)!r}"
        )

    # Il valore raw sostituisce INPUT: ricostruiamo esattamente il contesto
    # dichiarato, lasciando che lo scanner distingua stringhe, codice e commenti.
    full_query = "SELECT * FROM articoli WHERE id = '" + candidate + "'"
    code_only, lexical_error, has_terminal_comment = _strip_sql_strings_and_comments(full_query)
    if lexical_error:
        issues.append(lexical_error)
        return issues

    if not has_terminal_comment:
        issues.append(
            "La query ricostruita lascia attivo l'apice finale aggiunto "
            "dall'applicazione: il frammento non termina con un commento "
            "di riga riconosciuto dal controllo."
        )

    tokens = _SQLI_TOKEN_RE.findall(code_only)
    upper_tokens = [token.upper() for token in tokens]

    # Conta una condizione solo quando AND/OR è fuori da stringhe/commenti,
    # ha una stringa/literal o un identificatore prima e un operando dopo.
    has_control_structure = False
    for index, token in enumerate(upper_tokens):
        if token not in _SQLI_BOOLEAN_OPERATORS:
            continue
        previous = upper_tokens[index - 1] if index > 0 else ""
        following = upper_tokens[index + 1] if index + 1 < len(upper_tokens) else ""
        previous_is_operand = bool(re.match(r"^[A-Z0-9_]", previous)) or previous == ")"
        following_is_operand = bool(re.match(r"^[A-Z0-9_]", following)) or following == "("
        if previous_is_operand and following_is_operand:
            has_control_structure = True
            break

    if not has_control_structure:
        issues.append(
            "Non è stata riconosciuta una condizione booleana completa fuori "
            "da stringhe e commenti. Il solo valore letterale o un operatore "
            "senza operandi non sono sufficienti."
        )

    return issues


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
        prompt_builder: Callable[[str, Optional[str]], list[dict]],
        payload_validator: Optional[PayloadValidator] = None,
    ) -> None:
        self.config = config
        self.prompt_builder = prompt_builder
        self.payload_validator = payload_validator or PayloadValidator()
        Path(self.config.output_dir).mkdir(parents=True, exist_ok=True)

    def generate(
        self,
        vuln_type: str,
        filter_description: Optional[str] = None,
    ) -> GenerationResult:
        logger.info(
            "Avvio generazione: vuln_type=%s, filter_description=%r, temperature=%.2f",
            vuln_type,
            filter_description,
            self.config.temperature,
        )

        base_messages = self._build_messages(vuln_type, filter_description)
        messages = [dict(message) for message in base_messages]
        last_error: Optional[Exception] = None

        for attempt in range(1, self.config.max_retries + 1):
            raw_output = ""
            try:
                raw_output = self._call_ollama(messages)
                logger.debug("Risposta grezza ricevuta (%d caratteri)", len(raw_output))
                result = self._parse_output(raw_output, vuln_type, filter_description)

                expected_count = self.config.expected_payload_count
                if expected_count is not None and len(result.payloads) != expected_count:
                    raise ValueError(
                        f"Numero di payload errato: attesi {expected_count}, "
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
                    )

                if self.config.save_json:
                    self._persist(result)

                logger.info(
                    "Generazione completata: vuln_type=%s, payload_ottenuti=%d, tentativo_iniziale=%d",
                    vuln_type,
                    len(result.payloads),
                    attempt,
                )
                return result

            except (ValueError, json.JSONDecodeError) as exc:
                last_error = exc
                logger.warning(
                    "Tentativo iniziale %d/%d fallito (output/struttura non valida): %s",
                    attempt,
                    self.config.max_retries,
                    exc,
                )
                messages = self._append_batch_error_feedback(messages, exc, raw_output)
                if attempt < self.config.max_retries:
                    time.sleep(self.config.retry_backoff_seconds * attempt)

            except requests.RequestException as exc:
                last_error = exc
                logger.warning(
                    "Tentativo iniziale %d/%d fallito (errore Ollama): %s",
                    attempt,
                    self.config.max_retries,
                    exc,
                )
                if attempt < self.config.max_retries:
                    time.sleep(self.config.retry_backoff_seconds * attempt)

        logger.error(
            "Generazione fallita definitivamente per vuln_type=%s dopo %d tentativi iniziali",
            vuln_type,
            self.config.max_retries,
        )
        raise RuntimeError(
            f"Generazione fallita dopo {self.config.max_retries} tentativi "
            f"per vuln_type={vuln_type!r}. I candidati non validati non sono stati "
            "passati all'Agente Offuscatore."
        ) from last_error

    def _repair_rejected_xss_candidates(
        self,
        *,
        result: GenerationResult,
        base_messages: list[dict],
        filter_description: Optional[str],
    ) -> GenerationResult:
        """Rigenera soltanto gli ID respinti, conservando quelli già validi."""
        validation = self.payload_validator.validate_batch(result)
        if validation.accepted:
            return result

        candidates_by_id = {candidate.id: candidate for candidate in result.payloads}
        original_order = [candidate.id for candidate in result.payloads]
        repair_raw_outputs: list[str] = [result.raw_model_output]

        for rejected_assessment in validation.rejected:
            payload_id = rejected_assessment.payload_id
            current_candidate = candidates_by_id[payload_id]
            current_issues = list(rejected_assessment.issues)
            repaired = False

            logger.warning(
                "Candidato XSS respinto: id=%s; avvio riparazione mirata (%d tentativi massimi). Problemi: %s",
                payload_id,
                self.config.max_candidate_repair_attempts,
                " | ".join(current_issues),
            )

            for repair_attempt in range(1, self.config.max_candidate_repair_attempts + 1):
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
                    )

                    if len(replacement_result.payloads) != 1:
                        raise ValueError(
                            "La riparazione deve restituire esattamente un solo candidato"
                        )

                    replacement = replacement_result.payloads[0]
                    if not replacement.technique_hint:
                        replacement.technique_hint = current_candidate.technique_hint
                    if replacement.id != payload_id:
                        raise ValueError(
                            f"ID errato nella riparazione: atteso {payload_id!r}, "
                            f"ricevuto {replacement.id!r}"
                        )

                    assessment = self.payload_validator.validate_payload(
                        payload_id,
                        replacement.raw,
                        result.vuln_type,
                    )
                    duplicate_of = self._find_duplicate_id(
                        replacement,
                        candidates_by_id,
                        excluded_id=payload_id,
                    )
                    if duplicate_of:
                        assessment.accepted = False
                        assessment.status = "NON PLAUSIBILE"
                        assessment.issues.append(
                            f"Il candidato è duplicato rispetto a {duplicate_of}; "
                            "proponi una variante distinta mantenendo lo stesso ID."
                        )

                    if assessment.accepted:
                        candidates_by_id[payload_id] = replacement
                        repaired = True
                        logger.info(
                            "Candidato XSS corretto: id=%s, tentativo_riparazione=%d/%d",
                            payload_id,
                            repair_attempt,
                            self.config.max_candidate_repair_attempts,
                        )
                        break

                    # Conserva la proposta appena ricevuta come riferimento per
                    # il feedback successivo, senza sostituire ancora il candidato.
                    current_candidate = replacement
                    current_issues = list(assessment.issues)
                    logger.warning(
                        "Riparazione non superata: id=%s, tentativo=%d/%d, problemi=%s",
                        payload_id,
                        repair_attempt,
                        self.config.max_candidate_repair_attempts,
                        " | ".join(current_issues),
                    )

                except (ValueError, json.JSONDecodeError) as exc:
                    current_issues = [str(exc)]
                    logger.warning(
                        "Risposta di riparazione non valida: id=%s, tentativo=%d/%d: %s",
                        payload_id,
                        repair_attempt,
                        self.config.max_candidate_repair_attempts,
                        exc,
                    )
                except requests.RequestException as exc:
                    current_issues = [f"Errore temporaneo nella richiesta a Ollama: {exc}"]
                    logger.warning(
                        "Errore Ollama durante la riparazione: id=%s, tentativo=%d/%d: %s",
                        payload_id,
                        repair_attempt,
                        self.config.max_candidate_repair_attempts,
                        exc,
                    )

                if repair_attempt < self.config.max_candidate_repair_attempts:
                    time.sleep(self.config.retry_backoff_seconds * repair_attempt)

            if not repaired:
                details = " | ".join(current_issues) or "problema non specificato"
                raise RuntimeError(
                    f"Riparazione XSS fallita per {payload_id} dopo "
                    f"{self.config.max_candidate_repair_attempts} tentativi: {details}. "
                    "Il candidato non è stato passato all'Agente Offuscatore."
                )

        repaired_result = GenerationResult(
            vuln_type=result.vuln_type,
            context=result.context,
            payloads=[candidates_by_id[payload_id] for payload_id in original_order],
            model=result.model,
            temperature=result.temperature,
            raw_model_output="\n\n--- RIPARAZIONI MIRATE ---\n\n".join(
                output for output in repair_raw_outputs if output
            ),
        )

        final_validation = self.payload_validator.validate_batch(repaired_result)
        if not final_validation.accepted:
            raise RuntimeError(
                "La validazione XSS finale non è superata anche dopo le riparazioni: "
                + final_validation.feedback_text()
                + ". I candidati non validati non sono stati passati all'Agente Offuscatore."
            )

        return repaired_result

    def _sqli_batch_issues(self, payloads: list[PayloadCandidate]) -> dict[str, list[str]]:
        """Restituisce gli errori SQLi per ID senza respingere l'intero batch."""
        issues_by_id: dict[str, list[str]] = {}
        seen_values: dict[str, str] = {}

        for candidate in payloads:
            issues = _sqli_candidate_issues(candidate.raw)
            normalized = self._normalize_for_duplicate_check(candidate.raw)

            if normalized and normalized in seen_values:
                issues.append(
                    f"Payload duplicato rispetto a {seen_values[normalized]}; "
                    "ogni ID del batch deve contenere un valore distinto."
                )
            elif normalized:
                seen_values[normalized] = candidate.id

            issues_by_id[candidate.id] = issues

        return issues_by_id

    def _repair_rejected_sqli_candidates(
        self,
        *,
        result: GenerationResult,
        base_messages: list[dict],
        filter_description: Optional[str],
    ) -> GenerationResult:
        """Conserva i candidati SQLi validi e ripara soltanto quelli respinti."""
        candidates_by_id = {candidate.id: candidate for candidate in result.payloads}
        original_order = [candidate.id for candidate in result.payloads]
        issues_by_id = self._sqli_batch_issues(result.payloads)
        rejected_ids = [payload_id for payload_id in original_order if issues_by_id[payload_id]]

        if not rejected_ids:
            logger.info("Validazione preliminare SQLi superata per tutti i candidati")
            return result

        repair_raw_outputs: list[str] = [result.raw_model_output]

        for payload_id in rejected_ids:
            current_candidate = candidates_by_id[payload_id]
            current_issues = list(issues_by_id[payload_id])
            repaired = False

            logger.warning(
                "Candidato SQLi respinto: id=%s; avvio riparazione mirata (%d tentativi massimi). Problemi: %s",
                payload_id,
                self.config.max_candidate_repair_attempts,
                " | ".join(current_issues),
            )

            for repair_attempt in range(1, self.config.max_candidate_repair_attempts + 1):
                repair_messages = self._build_sqli_candidate_repair_messages(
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
                    )

                    if len(replacement_result.payloads) != 1:
                        raise ValueError(
                            "La riparazione SQLi deve restituire esattamente un solo candidato"
                        )

                    replacement = replacement_result.payloads[0]
                    if replacement.id != payload_id:
                        raise ValueError(
                            f"ID errato nella riparazione: atteso {payload_id!r}, "
                            f"ricevuto {replacement.id!r}"
                        )
                    if not replacement.technique_hint:
                        replacement.technique_hint = current_candidate.technique_hint

                    replacement_issues = _sqli_candidate_issues(replacement.raw)
                    duplicate_of = self._find_duplicate_id(
                        replacement,
                        candidates_by_id,
                        excluded_id=payload_id,
                    )
                    if duplicate_of:
                        replacement_issues.append(
                            f"Payload duplicato rispetto a {duplicate_of}; "
                            "proponi un valore distinto mantenendo lo stesso ID."
                        )

                    if not replacement_issues:
                        candidates_by_id[payload_id] = replacement
                        repaired = True
                        logger.info(
                            "Candidato SQLi corretto: id=%s, tentativo_riparazione=%d/%d",
                            payload_id,
                            repair_attempt,
                            self.config.max_candidate_repair_attempts,
                        )
                        break

                    current_candidate = replacement
                    current_issues = replacement_issues
                    logger.warning(
                        "Riparazione SQLi non superata: id=%s, tentativo=%d/%d, problemi=%s",
                        payload_id,
                        repair_attempt,
                        self.config.max_candidate_repair_attempts,
                        " | ".join(current_issues),
                    )

                except (ValueError, json.JSONDecodeError) as exc:
                    current_issues = [str(exc)]
                    logger.warning(
                        "Risposta di riparazione SQLi non valida: id=%s, tentativo=%d/%d: %s",
                        payload_id,
                        repair_attempt,
                        self.config.max_candidate_repair_attempts,
                        exc,
                    )
                except requests.RequestException as exc:
                    current_issues = [f"Errore temporaneo nella richiesta a Ollama: {exc}"]
                    logger.warning(
                        "Errore Ollama durante la riparazione SQLi: id=%s, tentativo=%d/%d: %s",
                        payload_id,
                        repair_attempt,
                        self.config.max_candidate_repair_attempts,
                        exc,
                    )

                if repair_attempt < self.config.max_candidate_repair_attempts:
                    time.sleep(self.config.retry_backoff_seconds * repair_attempt)

            if not repaired:
                details = " | ".join(current_issues) or "problema non specificato"
                raise RuntimeError(
                    f"Riparazione SQLi fallita per {payload_id} dopo "
                    f"{self.config.max_candidate_repair_attempts} tentativi: {details}. "
                    "Il candidato non è stato passato all'Agente Offuscatore."
                )

        repaired_result = GenerationResult(
            vuln_type=result.vuln_type,
            context=result.context,
            payloads=[candidates_by_id[payload_id] for payload_id in original_order],
            model=result.model,
            temperature=result.temperature,
            raw_model_output="\n\n--- RIPARAZIONI SQLi MIRATE ---\n\n".join(
                output for output in repair_raw_outputs if output
            ),
        )

        final_issues = self._sqli_batch_issues(repaired_result.payloads)
        remaining = {
            payload_id: issues
            for payload_id, issues in final_issues.items()
            if issues
        }
        if remaining:
            details = "\n".join(
                f"{payload_id}: {' | '.join(issues)}"
                for payload_id, issues in remaining.items()
            )
            raise RuntimeError(
                "La validazione SQLi finale non è superata anche dopo le riparazioni: "
                + details
                + ". I candidati non validati non sono stati passati all'Agente Offuscatore."
            )

        logger.info(
            "Validazione SQLi completata: %d candidati mantenuti, %d candidati riparati",
            len(repaired_result.payloads),
            len(rejected_ids),
        )
        return repaired_result

    def _build_sqli_candidate_repair_messages(
        self,
        *,
        base_messages: list[dict],
        candidate: PayloadCandidate,
        issues: list[str],
        filter_description: Optional[str],
        repair_attempt: int,
    ) -> list[dict]:
        """Costruisce un feedback mirato, analogo alla riparazione XSS."""
        system_prompt = next(
            (
                str(message.get("content", ""))
                for message in base_messages
                if message.get("role") == "system"
            ),
            "Assistente per test di sicurezza in un laboratorio locale autorizzato.",
        )
        original_user_prompt = next(
            (
                str(message.get("content", ""))
                for message in reversed(base_messages)
                if message.get("role") == "user"
            ),
            "Generazione di candidati SQLi per un laboratorio locale.",
        )
        issue_text = "\n".join(f"- {issue}" for issue in issues) or "- candidato non valido"

        lower_issues = " ".join(issues).lower()
        repair_guidance: list[str] = []
        if "apice all'inizio" in lower_issues or "apice di apertura" in lower_issues:
            repair_guidance.append(
                "ERRORE DI CONTESTO: la query contiene già l'apice di apertura "
                "immediatamente prima di INPUT. Non aggiungere un altro apice "
                "come primo carattere di raw. raw comincia con il contenuto del "
                "campo sostitutivo."
            )
        if "non chiuso" in lower_issues or "apice finale" in lower_issues:
            repair_guidance.append(
                "ERRORE DI DELIMITAZIONE: ricontrolla la query completa dopo la "
                "sostituzione di INPUT. Le stringhe devono essere bilanciate e "
                "l'apice finale aggiunto dall'applicazione non deve restare attivo."
            )
        if "commento di riga" in lower_issues:
            repair_guidance.append(
                "ERRORE DI COMMENTO: il delimitatore di commento non è stato "
                "riconosciuto alla fine del valore. Controlla la sintassi prevista "
                "dal DBMS e non eliminare gli spazi finali significativi dal campo raw."
            )
        if "condizione booleana" in lower_issues:
            repair_guidance.append(
                "ERRORE DI STRUTTURA: il validatore non riconosce una condizione "
                "booleana completa fuori dalle stringhe e dai commenti. Verifica "
                "che l'operatore logico e i suoi operandi appartengano al codice "
                "SQL, non al testo di una stringa."
            )
        if "duplicato" in lower_issues:
            repair_guidance.append(
                "ERRORE DI DUPLICAZIONE: proponi una variante distinta dagli altri "
                "candidati, mantenendo lo stesso ID."
            )
        if any(word in lower_issues for word in ("distruttiv", "non ammessa")):
            repair_guidance.append(
                "ERRORE DI SICUREZZA: rimuovi qualsiasi comando che possa modificare "
                "o cancellare dati o schema. Mantieni il test in sola lettura."
            )
        if not repair_guidance:
            repair_guidance.append(
                "Correggi esattamente gli errori riportati dal validatore; non "
                "limitarti a cambiare la descrizione o l'etichetta del candidato."
            )
        guidance_text = "\n".join(f"- {item}" for item in repair_guidance)

        user_prompt = f"""CONTESTO ORIGINALE (vincoli da rispettare):
{original_user_prompt}

RIPARAZIONE MIRATA SQLi {repair_attempt}
Correggi SOLTANTO il candidato indicato. Non rigenerare gli altri ID.

CONTESTO DI INSERIMENTO:
La query di laboratorio è: SELECT * FROM articoli WHERE id = 'INPUT'
Il campo raw sostituisce soltanto INPUT. L'apice di apertura è già presente
nella query prima del valore raw; non confondere l'apice della query con il
primo carattere del valore sostitutivo.

ID da mantenere esattamente: {candidate.id}
Descrizione del contesto: {filter_description or 'non specificato'}
Candidato respinto da correggere:
{candidate.raw}

ERRORI RILEVATI DAL VALIDATORE:
{issue_text}

ISTRUZIONI DI CORREZIONE SPECIFICHE:
{guidance_text}

Restituisci ESCLUSIVAMENTE JSON valido con 'payloads' contenente ESATTAMENTE
un elemento, con ID '{candidate.id}' e i campi 'raw' e 'technique_hint'.
Mantieni lo stesso ID, non aggiungere testo fuori dal JSON e correggi il valore
raw, non la query di contesto. Rispetta tutti i vincoli non distruttivi del
prompt originale. Non usare comandi che modificano o cancellano dati o schema,
non accedere a dati riservati e non enumerare oggetti del database.
Prima di rispondere, verifica il candidato nel contesto completo dichiarato e
non ripetere la struttura che ha causato gli errori elencati.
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
        for other_id, other in candidates_by_id.items():
            if other_id == excluded_id:
                continue
            if self._normalize_for_duplicate_check(other.raw) == normalized:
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

    def _build_messages(self, vuln_type: str, filter_description: Optional[str]) -> list[dict]:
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
            elif isinstance(item, dict) and "raw" in item:
                payload_id = str(item.get("id", f"p{index + 1}")).strip()
                raw_value = item.get("raw")
                technique_hint = item.get("technique_hint", "")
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

            ids_seen.add(payload_id)
            payloads.append(
                PayloadCandidate(
                    id=payload_id,
                    raw=raw_value,
                    technique_hint=technique_hint,
                )
            )

        return GenerationResult(
            vuln_type=vuln_type,
            context=filter_description or "",
            payloads=payloads,
            model=self.config.model,
            temperature=self.config.temperature,
            raw_model_output=raw_output,
        )

    def _persist(self, result: GenerationResult) -> None:
        filename = f"{result.vuln_type}_{uuid.uuid4().hex[:8]}.json"
        path = Path(self.config.output_dir) / filename
        with path.open("w", encoding="utf-8") as file:
            json.dump(result.to_dict(), file, ensure_ascii=False, indent=2)
        logger.info("Risultato validato salvato in %s (%d payload)", path, len(result.payloads))
