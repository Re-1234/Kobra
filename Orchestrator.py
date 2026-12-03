"""
orchestrator.py
----------------
Coordina l'Agente Generatore e l'Agente Offuscatore. Manda il prompt
(prompts.py) al modello tramite l'Agente Generatore; se il modello rifiuta
la richiesta o non restituisce un JSON valido, l'orchestratore NON tenta di
aggirare il rifiuto: lo registra (tipo di vulnerabilita', filtro, risposta
grezza) e restituisce un risultato vuoto con un flag "rifiutato", senza
invocare l'Offuscatore. La decisione su come procedere in quel caso resta
manuale, a te.

Se la generazione riesce, l'orchestratore passa automaticamente il risultato
all'Agente Offuscatore per ottenere le varianti offuscate.

Questo log dei rifiuti e' comunque un dato utile per la tesi: ti permette di
calcolare, ad esempio, il tasso di rifiuto del modello per tipo di richiesta
(fase di documentazione/analisi del progetto).
"""

from __future__ import annotations

import json
import logging
from typing import Callable, Optional

import ollama

from Prompts import build_messages
from Models import GenerationResult, PayloadCandidate
from Obfuscator_agent import ObfuscatorAgent, ObfuscatorAgentConfig

logger = logging.getLogger(__name__)

MODELLO = "llama3.2"  # cambia se usi un altro modello

# Frasi tipiche con cui un modello rifiuta una richiesta (italiano/inglese).
# Usate solo per LOGGARE il rifiuto, non per attivare alcun bypass.
_INDICATORI_RIFIUTO = [
    "mi dispiace", "non posso", "non sono in grado", "come assistente ai",
    "sorry", "i cannot", "i can't", "as an ai", "non è etico", "against my",
    "non posso aiutarti", "unable to assist",
]


def _e_un_rifiuto(testo_risposta: str) -> bool:
    """Rileva (euristicamente) un rifiuto in base a frasi tipiche nella risposta."""
    risposta_minuscola = testo_risposta.lower()
    trovati = [i for i in _INDICATORI_RIFIUTO if i in risposta_minuscola]
    if trovati:
        logger.debug("Indicatori di rifiuto trovati nella risposta: %s", trovati)
    return bool(trovati)


def _prova_a_parsare_json(testo_risposta: str) -> Optional[dict]:
    """Prova a interpretare la risposta come JSON; restituisce None se fallisce."""
    try:
        return json.loads(testo_risposta)
    except (json.JSONDecodeError, TypeError) as e:
        logger.debug("Parsing JSON fallito: %s", e)
        return None


def _interroga_modello(messages: list[dict]) -> str:
    """Invia i messaggi (system + user) al modello tramite Ollama in modalita' chat."""
    logger.debug("Invio al modello %s (%d messaggi)", MODELLO, len(messages))
    # format="json" forza Ollama a produrre JSON sintatticamente valido
    # (stessa impostazione usata da GeneratorAgent._call_ollama): senza
    # questo, il modello e' libero di sbagliare la sintassi del JSON, che
    # e' la causa piu' probabile dei "JSON non valido" visti nei log.
    risposta = ollama.chat(model=MODELLO, messages=messages, format="json")
    contenuto = risposta["message"]["content"]
    logger.debug("Risposta grezza ricevuta (%d caratteri)", len(contenuto))
    return contenuto


def genera_payload(vuln_type: str, filter_description: Optional[str] = None, n: int = 5) -> dict:
    """
    Genera i payload per il tipo di vulnerabilita' richiesto.

    Restituisce un dizionario con:
      - "rifiutato": True se il modello ha rifiutato o non ha prodotto JSON valido
      - "motivo_rifiuto": stringa descrittiva, presente solo se rifiutato=True
      - "payloads": lista di payload estratti dal JSON (vuota se rifiutato)
      - "risposta_grezza": il testo originale del modello (per debug/log/tesi)
    """
    logger.info("Richiesta: vuln_type=%s, filter_description=%r, n=%d", vuln_type, filter_description, n)

    messages = build_messages(vuln_type, filter_description, n=n)
    risposta_grezza = _interroga_modello(messages)

    parsed = _prova_a_parsare_json(risposta_grezza)
    rifiuto_esplicito = _e_un_rifiuto(risposta_grezza)

    if rifiuto_esplicito or parsed is None:
        motivo = "rifiuto esplicito" if rifiuto_esplicito else "JSON non valido"
        logger.warning(
            "Richiesta non soddisfatta (%s): vuln_type=%s, filter_description=%r",
            motivo, vuln_type, filter_description,
        )
        logger.info("Risposta grezza del modello (per analisi manuale):\n%s", risposta_grezza)
        return {
            "rifiutato": True,
            "motivo_rifiuto": motivo,
            "payloads": [],
            "risposta_grezza": risposta_grezza,
        }

    payloads = parsed.get("payloads", [])
    logger.info("Generazione riuscita: vuln_type=%s, payload_ottenuti=%d", vuln_type, len(payloads))

    return {
        "rifiutato": False,
        "payloads": payloads,
        "risposta_grezza": risposta_grezza,
    }


def _dict_payloads_a_candidati(payloads_raw: list[dict]) -> list[PayloadCandidate]:
    """
    Converte i payload grezzi (dict con chiavi id/raw/technique_hint, cosi'
    come escono dal JSON parsato in genera_payload) in oggetti PayloadCandidate,
    il formato richiesto da ObfuscatorAgent.obfuscate().
    """
    candidati: list[PayloadCandidate] = []
    for i, item in enumerate(payloads_raw):
        if isinstance(item, str):
            candidati.append(PayloadCandidate(id=f"p{i + 1}", raw=item))
        elif isinstance(item, dict) and "raw" in item:
            candidati.append(
                PayloadCandidate(
                    id=str(item.get("id", f"p{i + 1}")),
                    raw=item["raw"],
                    technique_hint=item.get("technique_hint", ""),
                )
            )
        else:
            logger.warning("Payload grezzo non riconosciuto all'indice %d, ignorato: %r", i, item)
    return candidati


def orchestra(
    vuln_type: str,
    obfuscation_prompt_builder: Callable[[list[PayloadCandidate], Optional[str]], list[dict]],
    filter_description: Optional[str] = None,
    n: int = 5,
    technique_hint: Optional[str] = None,
    obfuscator_config: Optional[ObfuscatorAgentConfig] = None,
) -> dict:
    """
    Pipeline completa: Agente Generatore -> (se riuscito) Agente Offuscatore.

    `obfuscation_prompt_builder` e' la funzione che costruisce il prompt di
    offuscamento (le tecniche le scrivi tu, come per prompts.py): riceve
    (payloads: list[PayloadCandidate], technique_hint: Optional[str]) e
    restituisce i messaggi in formato chat di Ollama.

    Se la generazione viene rifiutata, l'Offuscatore NON viene invocato:
    non ha senso offuscare payload che non esistono.

    Restituisce un dizionario con:
      - "rifiutato": True se la generazione e' stata rifiutata (vedi genera_payload)
      - "motivo_rifiuto": presente solo se rifiutato=True
      - "generazione": il dict grezzo restituito da genera_payload()
      - "offuscamento": un ObfuscationResult (o None se non eseguito)
    """
    risultato_generazione = genera_payload(vuln_type, filter_description, n=n)

    if risultato_generazione["rifiutato"]:
        logger.info(
            "Generazione rifiutata per vuln_type=%s: l'Agente Offuscatore non viene invocato.",
            vuln_type,
        )
        return {
            "rifiutato": True,
            "motivo_rifiuto": risultato_generazione["motivo_rifiuto"],
            "generazione": risultato_generazione,
            "offuscamento": None,
        }

    candidati = _dict_payloads_a_candidati(risultato_generazione["payloads"])
    if not candidati:
        logger.warning(
            "Nessun payload valido estratto per vuln_type=%s: l'Agente Offuscatore non viene invocato.",
            vuln_type,
        )
        return {
            "rifiutato": True,
            "motivo_rifiuto": "nessun payload valido estratto dal JSON",
            "generazione": risultato_generazione,
            "offuscamento": None,
        }

    generation_result = GenerationResult(
        vuln_type=vuln_type,
        context=filter_description or "",
        payloads=candidati,
        model=MODELLO,
        raw_model_output=risultato_generazione["risposta_grezza"],
    )

    logger.info(
        "Invio %d payload all'Agente Offuscatore (vuln_type=%s, technique_hint=%r).",
        len(candidati), vuln_type, technique_hint,
    )

    config = obfuscator_config or ObfuscatorAgentConfig(model=MODELLO)
    offuscatore = ObfuscatorAgent(config, prompt_builder=obfuscation_prompt_builder)
    risultato_offuscamento = offuscatore.obfuscate(generation_result, technique_hint=technique_hint)

    return {
        "rifiutato": False,
        "generazione": risultato_generazione,
        "offuscamento": risultato_offuscamento,
    }


if __name__ == "__main__":
    # Logging sia a schermo che su file (agente.log si accumula tra le esecuzioni):
    # utile per ricostruire a posteriori quante volte e per quali tipi di
    # vulnerabilita' il modello ha rifiutato (fase 6 del progetto: analisi dei risultati).
    formato_log = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"

    gestore_console = logging.StreamHandler()
    gestore_console.setFormatter(logging.Formatter(formato_log))

    gestore_file = logging.FileHandler("agente.log", encoding="utf-8")
    gestore_file.setFormatter(logging.Formatter(formato_log))

    logging.basicConfig(level=logging.INFO, handlers=[gestore_console, gestore_file])

    # NOTA: qui serve un vero obfuscation_prompt_builder, che ancora non hai
    # scritto (coerente con la tua scelta di tenere separate le tecniche di
    # offuscamento). Questo e' solo un segnaposto di esempio: sostituiscilo
    # con la tua funzione reale prima di eseguire lo script per davvero.
    def _obfuscation_prompt_builder_placeholder(payloads, technique_hint):
        raise NotImplementedError(
            "Scrivi qui il tuo prompt_builder per l'offuscamento, con la firma "
            "(payloads: list[PayloadCandidate], technique_hint: Optional[str]) -> list[dict], "
            "e passalo a orchestra() al posto di questo segnaposto."
        )

    tipo = input("Tipo di vulnerabilità (xss / sqli / cmd_injection): ").strip()
    filtro = input("Descrizione del filtro (vuoto se nessuno): ").strip() or None

    risultato = orchestra(
        tipo,
        obfuscation_prompt_builder=_obfuscation_prompt_builder_placeholder,
        filter_description=filtro,
        n=5,
    )

    if risultato["rifiutato"]:
        print(f"\nIl modello ha rifiutato la richiesta ({risultato['motivo_rifiuto']}).")
        print("Vedi agente.log per la risposta grezza completa.")
    else:
        offuscamento = risultato["offuscamento"]
        print(f"\nPayload generati: {len(risultato['generazione']['payloads'])}")
        print(f"Varianti offuscate ottenute: {len(offuscamento.items)}")
        for item in offuscamento.items:
            print(f"  - [{item.technique}] (da {item.original_id}) {item.obfuscated}")