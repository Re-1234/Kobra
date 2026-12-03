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
    save_json: bool = False  # True per tornare a salvare il JSON grezzo su file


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
                if self.config.save_json:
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
        raw_per_id = {p.id: p.raw for p in generation_result.payloads}

        items: list[ObfuscatedPayload] = []
        id_gia_visti: set[str] = set()
        for i, item in enumerate(items_raw):
            if not isinstance(item, dict) or "original_id" not in item or "obfuscated" not in item:
                raise ValueError(f"Formato elemento non riconosciuto all'indice {i}: {item!r}")

            original_id = str(item["original_id"])
            if original_id not in id_originali_validi:
                raise ValueError(
                    f"original_id={original_id!r} all'indice {i} non corrisponde a nessun "
                    f"payload originale ricevuto ({sorted(id_originali_validi)})"
                )
            if original_id in id_gia_visti:
                raise ValueError(
                    f"original_id={original_id!r} compare piu' volte: e' atteso un solo "
                    f"payload offuscato per ciascun id"
                )
            id_gia_visti.add(original_id)

            obfuscated_text = item["obfuscated"]
            original_text = raw_per_id[original_id]

            if obfuscated_text.strip() == original_text.strip():
                # Il modello ha restituito il payload invariato (eventualmente con
                # un'etichetta "technique" fuorviante): non e' un offuscamento valido.
                raise ValueError(
                    f"original_id={original_id!r}: il payload offuscato e' identico "
                    f"all'originale, nessuna trasformazione applicata"
                )

            # Controllo euristico di troncamento/corruzione sintattica: non prova che
            # il payload sia "corretto" (non possiamo saperlo senza eseguirlo), ma
            # intercetta i casi piu' evidenti di risposta tagliata a meta'.
            if "<" in original_text and obfuscated_text.count("<") != obfuscated_text.count(">"):
                raise ValueError(
                    f"original_id={original_id!r}: tag HTML non bilanciati nel payload "
                    f"offuscato (probabile troncamento): {obfuscated_text!r}"
                )
            if obfuscated_text.count('"') % 2 != 0 or obfuscated_text.count("'") % 2 != 0:
                raise ValueError(
                    f"original_id={original_id!r}: virgolette non bilanciate nel payload "
                    f"offuscato (probabile troncamento/corruzione): {obfuscated_text!r}"
                )

            items.append(
                ObfuscatedPayload(
                    original_id=original_id,
                    obfuscated=obfuscated_text,
                    technique=item.get("technique", ""),
                )
            )

        mancanti = id_originali_validi - id_gia_visti
        if mancanti:
            raise ValueError(f"Mancano payload offuscati per gli id: {sorted(mancanti)}")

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

    def export_to_txt(self, result: ObfuscationResult, path: Optional[str] = None) -> Path:
        """
        Esporta solo i payload offuscati (result.items) in un file di testo
        semplice, un payload per riga, con un commento sopra che indica
        l'id originale e la tecnica usata. Comodo per copiare/incollare
        durante i test manuali su DVWA o sul tuo sito di test.

        Se `path` non e' specificato, salva in
        <output_dir>/<vuln_type>_obfuscated_<id>.txt
        """
        if path is None:
            filename = f"{result.vuln_type}_obfuscated_{uuid.uuid4().hex[:8]}.txt"
            out_path = Path(self.config.output_dir) / filename
        else:
            out_path = Path(path)
        out_path.parent.mkdir(parents=True, exist_ok=True)

        with open(out_path, "w", encoding="utf-8") as f:
            for item in result.items:
                f.write(f"# da {item.original_id} - tecnica: {item.technique or 'n/d'}\n")
                f.write(f"{item.obfuscated}\n\n")

        logger.info("Payload offuscati esportati in %s (%d voci)", out_path, len(result.items))
        return out_path


# ---------------------------------------------------------------------------
# Esempio di utilizzo (il prompt_builder di offuscamento lo scrivi tu)
# ---------------------------------------------------------------------------

if __name__ == "__main__":

    def my_obfuscation_prompt_builder(
        payloads: list[PayloadCandidate], technique_hint: Optional[str]
    ) -> list[dict]:
        """
        Sostituisci questa funzione con il tuo prompt di offuscamento (come
        concordato, lo scrivi tu). Deve restituire i messaggi in formato chat
        di Ollama e istruire il modello a rispondere ESCLUSIVAMENTE con un JSON:
            {"obfuscated": [{"original_id": "...", "obfuscated": "...", "technique": "..."}, ...]}
        con un elemento per ciascun payload in `payloads` (identificato da .id e .raw).
        """
        raise NotImplementedError("Inserisci qui il tuo prompt di offuscamento")

    config = ObfuscatorAgentConfig(temperature=0.4)
    agent = ObfuscatorAgent(config, prompt_builder=my_obfuscation_prompt_builder)

    # Esempio: generation_result verrebbe normalmente passato dall'orchestratore,
    # come output di GeneratorAgent.generate(...) / orchestrator.genera_payload(...)
    esempio_generation_result = GenerationResult(
        vuln_type="xss",
        context="blocca la stringa <script>",
        payloads=[PayloadCandidate(id="p1", raw="<img src=x onerror=alert(1)>")],
        model="llama3.2",
        temperature=0.8,
    )

    result = agent.obfuscate(esempio_generation_result)
    print(f"Generate {len(result.items)} varianti offuscate per {result.vuln_type}")