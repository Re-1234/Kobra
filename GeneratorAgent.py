"""Agente Generatore con controllo statico prima della restituzione.

La logica di generazione resta affidata a Ollama/LLM. PayloadValidator è un
componente Python deterministico che intercetta candidati XSS palesemente
malformati prima che l'Orchestrator li passi all'ObfuscatorAgent.
"""

from __future__ import annotations

import json
import logging
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

import requests

from Models import PayloadCandidate, GenerationResult
from payload_validator import PayloadValidator, XSS_GENERATION_RULES

logger = logging.getLogger(__name__)


@dataclass
class GeneratorAgentConfig:
    ollama_host: str = "http://localhost:11434"
    model: str = "llama3.2"
    temperature: float = 0.8
    top_p: float = 0.9
    max_retries: int = 3
    retry_backoff_seconds: float = 2.0
    request_timeout_seconds: int = 120
    output_dir: str = "output/generated_payloads"
    save_json: bool = False
    validate_xss: bool = True
    # Se valorizzato, impone al generatore il numero esatto di candidati richiesti
    # dall'Orchestrator (es. expected_payload_count=n).
    expected_payload_count: Optional[int] = None

    def __post_init__(self) -> None:
        if self.expected_payload_count is not None and self.expected_payload_count < 1:
            raise ValueError("expected_payload_count deve essere almeno 1 oppure None")


class GeneratorAgent:
    """Genera i candidati e li restituisce solo dopo il gate di qualità."""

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

        messages = self._build_messages(vuln_type, filter_description)
        last_error: Optional[Exception] = None
        expected_ids: Optional[set[str]] = None

        for attempt in range(1, self.config.max_retries + 1):
            try:
                raw_output = self._call_ollama(messages)
                logger.debug("Risposta grezza ricevuta (%d caratteri)", len(raw_output))
                result = self._parse_output(raw_output, vuln_type, filter_description)

                # Rispetta il conteggio richiesto dall'Orchestrator. Questo controllo
                # è separato dalla validazione XSS e vale per tutti i tipi di input.
                expected_count = self.config.expected_payload_count
                if expected_count is not None and len(result.payloads) != expected_count:
                    count_error = ValueError(
                        f"Numero di payload errato: attesi {expected_count}, "
                        f"ricevuti {len(result.payloads)}"
                    )
                    messages = messages + [
                        {"role": "assistant", "content": raw_output},
                        {
                            "role": "user",
                            "content": (
                                f"La risposta deve contenere ESATTAMENTE {expected_count} elementi "
                                f"nell'array 'payloads', ma ne hai restituiti {len(result.payloads)}. "
                                "Rigenera l'intero array mantenendo ID univoci e il formato JSON "
                                "richiesto. Non aggiungere testo fuori dal JSON."
                            ),
                        },
                    ]
                    raise count_error

                current_ids = {candidate.id for candidate in result.payloads}
                if expected_ids is None:
                    expected_ids = current_ids
                elif current_ids != expected_ids:
                    raise ValueError(
                        "Il retry ha modificato gli ID o il numero dei payload: "
                        f"attesi={sorted(expected_ids)}, ricevuti={sorted(current_ids)}"
                    )

                if vuln_type.lower() == "xss" and self.config.validate_xss:
                    validation = self.payload_validator.validate_batch(result)
                    rejected = validation.rejected
                    if rejected:
                        details = validation.feedback_text()
                        last_error = ValueError(
                            "Controllo statico XSS non superato per: "
                            + ", ".join(item.payload_id for item in rejected)
                        )
                        logger.warning(
                            "Validazione XSS non superata: %d/%d candidati respinti al tentativo %d/%d",
                            len(rejected),
                            len(validation.assessments),
                            attempt,
                            self.config.max_retries,
                        )

                        # Il retry include l'output precedente e gli errori
                        # puntuali. Non si ripete quindi il prompt identico.
                        messages = messages + [
                            {"role": "assistant", "content": raw_output},
                            {
                                "role": "user",
                                "content": (
                                    "La validazione statica ha individuato i problemi seguenti. "
                                    "Rigenera i candidati respinti mantenendo gli stessi ID, lo stesso "
                                    "numero complessivo di elementi e il JSON richiesto. Mantieni "
                                    "invariati i candidati già conformi. Correggi la struttura HTML, "
                                    "gli attributi e gli identificatori JavaScript segnalati. Non "
                                    "sostituire un candidato XSS con testo ordinario, un iframe che "
                                    "carica soltanto una pagina o markup codificato che nel normale "
                                    "corpo HTML diventerebbe testo. Se non puoi correggere un ID, "
                                    "non inventare una stringa: segnala il limite nel campo raw.\n\n"
                                    "Problemi per ID:\n" + details
                                ),
                            },
                        ]
                        raise last_error

                if self.config.save_json:
                    self._persist(result)

                logger.info(
                    "Generazione completata: vuln_type=%s, payload_ottenuti=%d, tentativo=%d",
                    vuln_type,
                    len(result.payloads),
                    attempt,
                )
                return result

            except (ValueError, json.JSONDecodeError) as exc:
                last_error = exc
                logger.warning(
                    "Tentativo %d/%d fallito (output/validazione non valido): %s",
                    attempt,
                    self.config.max_retries,
                    exc,
                )
                if attempt < self.config.max_retries:
                    time.sleep(self.config.retry_backoff_seconds * attempt)

            except requests.RequestException as exc:
                last_error = exc
                logger.warning(
                    "Tentativo %d/%d fallito (errore di rete verso Ollama): %s",
                    attempt,
                    self.config.max_retries,
                    exc,
                )
                if attempt < self.config.max_retries:
                    time.sleep(self.config.retry_backoff_seconds * attempt)

        logger.error(
            "Generazione fallita definitivamente per vuln_type=%s dopo %d tentativi",
            vuln_type,
            self.config.max_retries,
        )
        raise RuntimeError(
            f"Generazione fallita dopo {self.config.max_retries} tentativi "
            f"per vuln_type={vuln_type!r}. I candidati non validati non sono stati "
            "passati all'Agente Offuscatore."
        ) from last_error

    def _build_messages(self, vuln_type: str, filter_description: Optional[str]) -> list[dict]:
        built = self.prompt_builder(vuln_type, filter_description)
        messages = [dict(message) for message in built]

        # Ribadisce il numero esatto richiesto anche nel prompt iniziale.
        if self.config.expected_payload_count is not None:
            user_index = next(
                (
                    index
                    for index in range(len(messages) - 1, -1, -1)
                    if messages[index].get("role") == "user"
                ),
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
                (
                    index
                    for index in range(len(messages) - 1, -1, -1)
                    if messages[index].get("role") == "user"
                ),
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
        response = requests.post(
            url,
            json=payload,
            timeout=self.config.request_timeout_seconds,
        )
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
                raise ValueError(f"ID duplicato nella risposta del generatore: {payload_id!r}")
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
