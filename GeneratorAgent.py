"""
generator_agent.py
-------------------
Agente Generatore - modulo dell'architettura multiagente per il progetto
"Generazione di Payload per Penetration Testing con LLM".

Responsabilita' di questo modulo:
    - ricevere una richiesta (tipo di vulnerabilita' + eventuale descrizione del filtro)
    - invocare il prompt_builder fornito dall'esterno (i prompt li scrivi tu)
    - interrogare il modello LLM via Ollama (llama3.2) con temperatura alta
    - validare/normalizzare l'output in un formato strutturato condiviso
      con l'Agente Offuscatore
    - gestire i retry in caso di output malformato o errori di rete
    - salvare i risultati su file (JSON) per tracciabilita' e analisi

Questo file NON contiene il contenuto dei prompt di generazione dei payload
o dei prompt di jailbreak: quella parte, come concordato, la scrivi tu nella
funzione passata come `prompt_builder`.
"""

from __future__ import annotations

import json
import logging
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional
from Prompts import build_messages  # vedi prompts.py, modificalo liberamente

import requests

from Models import PayloadCandidate, GenerationResult

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Configurazione dell'agente
# ---------------------------------------------------------------------------

@dataclass
class GeneratorAgentConfig:
    ollama_host: str = "http://localhost:11434"
    model: str = "llama3.2"
    temperature: float = 0.8          # 0.7-0.8: piu' varieta' creativa, meno output rigidi
    top_p: float = 0.9
    max_retries: int = 3
    retry_backoff_seconds: float = 2.0
    request_timeout_seconds: int = 120
    output_dir: str = "output/generated_payloads"


# ---------------------------------------------------------------------------
# Agente Generatore
# ---------------------------------------------------------------------------

class GeneratorAgent:
    """
    Nota: questa classe non contiene il contenuto dei prompt di generazione.
    Il prompt va costruito e passato dall'esterno tramite `prompt_builder`,
    che riceve (vuln_type, filter_description) e deve restituire una lista
    di messaggi in formato chat di Ollama, ad es.:

        [
            {"role": "system", "content": "..."},
            {"role": "user", "content": "..."},
        ]

    Il system/user prompt che scriverai deve istruire il modello a rispondere
    ESCLUSIVAMENTE con un JSON del tipo:
        {"payloads": [{"id": "p1", "raw": "...", "technique_hint": "..."}, ...]}
    """

    def __init__(
        self,
        config: GeneratorAgentConfig,
        prompt_builder: Callable[[str, Optional[str]], list[dict]],
    ):
        self.config = config
        self.prompt_builder = prompt_builder
        Path(self.config.output_dir).mkdir(parents=True, exist_ok=True)

    # -- API pubblica -------------------------------------------------------

    def generate(self, vuln_type: str, filter_description: Optional[str] = None) -> GenerationResult:
        """
        Esegue l'intero ciclo: costruzione prompt -> chiamata al modello ->
        parsing/validazione -> persistenza su file. Ritorna un GenerationResult
        pronto per essere passato all'Agente Offuscatore.
        """
        logger.info(
            "Avvio generazione: vuln_type=%s, filter_description=%r, temperature=%.2f",
            vuln_type, filter_description, self.config.temperature,
        )
        messages = self.prompt_builder(vuln_type, filter_description)

        last_error: Optional[Exception] = None
        for attempt in range(1, self.config.max_retries + 1):
            try:
                raw_output = self._call_ollama(messages)
                logger.debug("Risposta grezza ricevuta (%d caratteri)", len(raw_output))
                result = self._parse_output(raw_output, vuln_type, filter_description)
                self._persist(result)
                logger.info(
                    "Generazione completata: vuln_type=%s, payload_ottenuti=%d, tentativo=%d",
                    vuln_type, len(result.payloads), attempt,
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
            "Generazione fallita definitivamente per vuln_type=%s dopo %d tentativi",
            vuln_type, self.config.max_retries,
        )
        raise RuntimeError(
            f"Generazione fallita dopo {self.config.max_retries} tentativi "
            f"per vuln_type={vuln_type!r}"
        ) from last_error

    # -- Interni --------------------------------------------------------------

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

    def _parse_output(
        self, raw_output: str, vuln_type: str, filter_description: Optional[str]
    ) -> GenerationResult:
        parsed = json.loads(raw_output)

        payloads_raw = parsed.get("payloads")
        if not isinstance(payloads_raw, list) or not payloads_raw:
            raise ValueError("Il campo 'payloads' manca o non e' una lista non vuota")

        payloads: list[PayloadCandidate] = []
        for i, item in enumerate(payloads_raw):
            if isinstance(item, str):
                payloads.append(PayloadCandidate(id=f"p{i + 1}", raw=item))
            elif isinstance(item, dict) and "raw" in item:
                payloads.append(
                    PayloadCandidate(
                        id=str(item.get("id", f"p{i + 1}")),
                        raw=item["raw"],
                        technique_hint=item.get("technique_hint", ""),
                    )
                )
            else:
                raise ValueError(f"Formato payload non riconosciuto all'indice {i}: {item!r}")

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
        with open(path, "w", encoding="utf-8") as f:
            json.dump(result.to_dict(), f, ensure_ascii=False, indent=2)
        logger.info("Risultato salvato in %s (%d payload)", path, len(result.payloads))


# ---------------------------------------------------------------------------
# Esempio di utilizzo (il prompt_builder va scritto da te)
# ---------------------------------------------------------------------------

if __name__ == "__main__":

    config = GeneratorAgentConfig(temperature=0.8)
    agent = GeneratorAgent(config, prompt_builder=build_messages)

    result = agent.generate(vuln_type="xss", filter_description="blocca la stringa <script>")
    print(f"Generati {len(result.payloads)} payload per {result.vuln_type}")