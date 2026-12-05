"""Agente Generatore: chiama Ollama e valida/normalizza l'output JSON."""

from __future__ import annotations

import json
import logging
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

import requests

from Models import GenerationResult, PayloadCandidate
from payload_quality import assess_xss_payload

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
    expected_payload_count: Optional[int] = None


class GeneratorAgent:
    """Genera candidati per il tipo di vulnerabilità indicato."""

    def __init__(
        self,
        config: GeneratorAgentConfig,
        prompt_builder: Callable[[str, Optional[str]], list[dict]],
    ):
        if config.max_retries < 1:
            raise ValueError("max_retries deve essere almeno 1")
        self.config = config
        self.prompt_builder = prompt_builder
        Path(self.config.output_dir).mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _append_quality_feedback(
        messages: list[dict], raw_output: str, issues_by_id: dict[str, list[str]]
    ) -> list[dict]:
        corrected = [dict(message) for message in messages]
        if raw_output:
            corrected.append({"role": "assistant", "content": raw_output})
        detail = "\n".join(
            f"{payload_id}: " + " | ".join(issues)
            for payload_id, issues in issues_by_id.items()
        )
        corrected.append(
            {
                "role": "user",
                "content": (
                    "La risposta precedente contiene candidati XSS non plausibili. "
                    "Correggi gli ID indicati mantenendo lo stesso numero di elementi e gli stessi ID. "
                    "Ogni candidato deve essere un input completo per un test locale e deve contenere "
                    "un comportamento dimostrativo innocuo. Non sostituire un candidato con testo "
                    "ordinario o con un iframe che carica soltanto una pagina. Non modificare la "
                    "capitalizzazione degli identificatori JavaScript. Problemi rilevati:\n" + detail
                    + "\nRestituisci esclusivamente l'intero JSON nel formato concordato."
                ),
            }
        )
        return corrected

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
        messages = self.prompt_builder(vuln_type, filter_description)
        last_error: Optional[Exception] = None

        for attempt in range(1, self.config.max_retries + 1):
            raw_output = ""
            try:
                raw_output = self._call_ollama(messages)
                result = self._parse_output(raw_output, vuln_type, filter_description)

                # Evita duplicati esatti nel lotto, senza pretendere di misurare
                # la diversità semantica o strutturale con una semplice euristica.
                seen: set[str] = set()
                duplicates: list[str] = []
                for candidate in result.payloads:
                    fingerprint = candidate.raw.strip()
                    if fingerprint in seen:
                        duplicates.append(candidate.id)
                    seen.add(fingerprint)
                if duplicates:
                    messages = [dict(message) for message in messages] + [
                        {"role": "assistant", "content": raw_output},
                        {
                            "role": "user",
                            "content": (
                                "La risposta contiene valori raw duplicati per gli ID: "
                                + ", ".join(duplicates)
                                + ". Rigenera l'intero lotto mantenendo il numero richiesto, "
                                "gli ID univoci e valori distinti. Restituisci solo il JSON."
                            ),
                        },
                    ]
                    raise ValueError(
                        "Payload duplicati nel lotto: " + ", ".join(duplicates)
                    )

                if self.config.expected_payload_count is not None and len(result.payloads) != self.config.expected_payload_count:
                    messages = [dict(message) for message in messages] + [
                        {"role": "assistant", "content": raw_output},
                        {
                            "role": "user",
                            "content": (
                                f"La risposta contiene {len(result.payloads)} payload; ne sono richiesti "
                                f"esattamente {self.config.expected_payload_count}. Restituisci l'intero "
                                "JSON con esattamente quel numero di elementi e ID univoci."
                            ),
                        },
                    ]
                    raise ValueError("Numero di payload diverso da quello richiesto")

                if vuln_type.strip().lower() == "xss":
                    invalid: dict[str, list[str]] = {}
                    for candidate in result.payloads:
                        assessment = assess_xss_payload(candidate.raw)
                        if assessment.status == "NON PLAUSIBILE":
                            invalid[candidate.id] = assessment.issues
                    if invalid:
                        messages = self._append_quality_feedback(messages, raw_output, invalid)
                        raise ValueError(
                            "Controllo statico XSS non superato per: " + ", ".join(invalid)
                        )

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
                    "Tentativo %d/%d fallito (output/qualità non valido): %s",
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

        raise RuntimeError(
            f"Generazione fallita dopo {self.config.max_retries} tentativi per vuln_type={vuln_type!r}"
        ) from last_error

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
        vuln_type: str,
        filter_description: Optional[str],
    ) -> GenerationResult:
        parsed = json.loads(raw_output)
        payloads_raw = parsed.get("payloads")
        if not isinstance(payloads_raw, list) or not payloads_raw:
            raise ValueError("Il campo 'payloads' manca o non è una lista non vuota")

        payloads: list[PayloadCandidate] = []
        seen_ids: set[str] = set()
        for index, item in enumerate(payloads_raw, start=1):
            if isinstance(item, str):
                payload_id, raw, hint = f"p{index}", item, ""
            elif isinstance(item, dict) and "raw" in item:
                payload_id = str(item.get("id", f"p{index}")).strip()
                raw = item.get("raw")
                hint = item.get("technique_hint", "")
            else:
                raise ValueError(f"Formato payload non riconosciuto all'indice {index - 1}: {item!r}")

            if not payload_id or payload_id in seen_ids:
                raise ValueError(f"ID payload vuoto o duplicato: {payload_id!r}")
            if not isinstance(raw, str) or not raw.strip():
                raise ValueError(f"Il payload {payload_id} è vuoto o non testuale")
            if not isinstance(hint, str):
                hint = str(hint)

            seen_ids.add(payload_id)
            payloads.append(PayloadCandidate(id=payload_id, raw=raw, technique_hint=hint))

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
        logger.info("Generazione salvata in %s (%d payload)", path, len(result.payloads))
