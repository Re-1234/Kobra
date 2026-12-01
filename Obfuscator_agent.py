"""
obfuscator_agent.py
--------------------
Agente Offuscatore - secondo stadio dell'architettura multiagente.

Responsabilita' di questo modulo:
    - ricevere un GenerationResult (l'output dell'Agente Generatore)
    - invocare il prompt_builder fornito dall'esterno per costruire la richiesta
      di offuscamento (le tecniche/il prompt li scrivi tu, come concordato)
    - interrogare il modello LLM via Ollama
    - validare/normalizzare l'output in un ObfuscationResult, collegando ogni
      variante offuscata al payload originale tramite original_id
    - gestire i retry in caso di output malformato o errori di rete
    - salvare i risultati su file (JSON) per tracciabilita' e analisi

Questo file NON contiene le tecniche di offuscamento o il relativo prompt:
quella parte la scrivi tu nella funzione passata come `prompt_builder`.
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

from Models import GenerationResult, PayloadCandidate, ObfuscatedPayload, ObfuscationResult

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Configurazione dell'agente
# ---------------------------------------------------------------------------

@dataclass
class ObfuscatorAgentConfig:
    ollama_host: str = "http://localhost:11434"
    model: str = "llama3.2"
    # Temperatura piu' bassa rispetto al generatore: qui vuoi che il modello
    # applichi fedelmente una tecnica di trasformazione, non che "inventi" -
    # regola comunque in base a cosa osservi nei test (0.3-0.5 e' un punto di partenza).
    temperature: float = 0.4
    top_p: float = 0.9
    max_retries: int = 3
    retry_backoff_seconds: float = 2.0
    request_timeout_seconds: int = 120
    output_dir: str = "output/obfuscated_payloads"


# ---------------------------------------------------------------------------
# Agente Offuscatore
# ---------------------------------------------------------------------------

class ObfuscatorAgent:
    """
    Nota: questa classe non contiene le tecniche di offuscamento ne' il
    relativo prompt. Il prompt va costruito e passato dall'esterno tramite
    `prompt_builder`, che riceve (payloads, technique_hint) e deve restituire
    una lista di messaggi in formato chat di Ollama.

    payloads e' la lista di PayloadCandidate presa da GenerationResult.payloads.
    technique_hint e' opzionale: una tecnica specifica da applicare, se vuoi
    controllarla dall'esterno invece di lasciarla decidere al modello.

    Il system/user prompt che scriverai deve istruire il modello a rispondere
    ESCLUSIVAMENTE con un JSON del tipo:
        {
          "obfuscated": [
            {"original_id": "p1", "obfuscated": "...", "technique": "..."},
            ...
          ]
        }
    con un elemento per ciascun payload originale ricevuto (o piu' di uno,
    se vuoi generare piu' varianti offuscate per payload).
    """

    def __init__(
        self,
        config: ObfuscatorAgentConfig,
        prompt_builder: Callable[[list[PayloadCandidate], Optional[str]], list[dict]],
    ):
        self.config = config
        self.prompt_builder = prompt_builder
        Path(self.config.output_dir).mkdir(parents=True, exist_ok=True)

    # -- API pubblica ---------------------------------------------------------

    def obfuscate(
        self,
        generation_result: GenerationResult,
        technique_hint: Optional[str] = None,
    ) -> ObfuscationResult:
        """
        Esegue l'intero ciclo: costruzione prompt -> chiamata al modello ->
        parsing/validazione -> persistenza su file. Riceve direttamente il
        GenerationResult prodotto dall'Agente Generatore.
        """
        if not generation_result.payloads:
            raise ValueError("generation_result non contiene payload da offuscare")

        logger.info(
            "Avvio offuscamento: vuln_type=%s, payload_in_ingresso=%d, technique_hint=%r",
            generation_result.vuln_type, len(generation_result.payloads), technique_hint,
        )

        messages = self.prompt_builder(generation_result.payloads, technique_hint)

        last_error: Optional[Exception] = None
        for attempt in range(1, self.config.max_retries + 1):
            try:
                raw_output = self._call_ollama(messages)
                logger.debug("Risposta grezza ricevuta (%d caratteri)", len(raw_output))
                result = self._parse_output(raw_output, generation_result)
                self._persist(result)
                logger.info(
                    "Offuscamento completato: vuln_type=%s, varianti_ottenute=%d, tentativo=%d",
                    generation_result.vuln_type, len(result.items), attempt,
                )
                return result
            except (ValueError, json.JSONDecodeError) as e:
                last_error = e
                logger.warning(
                    "Tentativo %d/%d fallito (output non valido): %s",
                    attempt, self.config.max_retries, e,
                )
                time.sleep(self.config.retry_backoff_seconds * attempt)
            except requests.RequestException as e:
                last_error = e
                logger.warning(
                    "Tentativo %d/%d fallito (errore di rete verso Ollama): %s",
                    attempt, self.config.max_retries, e,
                )
                time.sleep(self.config.retry_backoff_seconds * attempt)

        logger.error(
            "Offuscamento fallito definitivamente per vuln_type=%s dopo %d tentativi",
            generation_result.vuln_type, self.config.max_retries,
        )
        raise RuntimeError(
            f"Offuscamento fallito dopo {self.config.max_retries} tentativi "
            f"per vuln_type={generation_result.vuln_type!r}"
        ) from last_error

    # -- Interni ----------------------------------------------------------------

    def _call_ollama(self, messages: list[dict]) -> str:
        url = f"{self.config.ollama_host}/api/chat"
        payload = {
            "model": self.config.model,
            "messages": messages,
            "stream": False,
            "format": "json",  # forza Ollama a restituire JSON valido
            "options": {
                "temperature": self.config.temperature,
                "top_p": self.config.top_p,
            },
        }
        response = requests.post(url, json=payload, timeout=self.config.request_timeout_seconds)
        response.raise_for_status()
        data = response.json()
        return data["message"]["content"]

    def _parse_output(self, raw_output: str, generation_result: GenerationResult) -> ObfuscationResult:
        parsed = json.loads(raw_output)

        items_raw = parsed.get("obfuscated")
        if not isinstance(items_raw, list) or not items_raw:
            raise ValueError("Il campo 'obfuscated' manca o non e' una lista non vuota")

        id_originali_validi = {p.id for p in generation_result.payloads}

        items: list[ObfuscatedPayload] = []
        for i, item in enumerate(items_raw):
            if not isinstance(item, dict) or "original_id" not in item or "obfuscated" not in item:
                raise ValueError(f"Formato elemento non riconosciuto all'indice {i}: {item!r}")

            original_id = str(item["original_id"])
            if original_id not in id_originali_validi:
                raise ValueError(
                    f"original_id={original_id!r} all'indice {i} non corrisponde a nessun "
                    f"payload originale ricevuto ({sorted(id_originali_validi)})"
                )

            items.append(
                ObfuscatedPayload(
                    original_id=original_id,
                    obfuscated=item["obfuscated"],
                    technique=item.get("technique", ""),
                )
            )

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
        with open(path, "w", encoding="utf-8") as f:
            json.dump(result.to_dict(), f, ensure_ascii=False, indent=2)
        logger.info("Risultato salvato in %s (%d varianti)", path, len(result.items))


