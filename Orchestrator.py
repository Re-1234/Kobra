"""
orchestrator.py
----------------
Coordina l'Agente Generatore: manda il prompt (prompts.py) al modello e
restituisce i payload ottenuti. Se il modello rifiuta la richiesta o non
restituisce un JSON valido, l'orchestratore NON tenta di aggirare il rifiuto:
lo registra (tipo di vulnerabilita', filtro, risposta grezza) e restituisce
un risultato vuoto con un flag "rifiutato". La decisione su come procedere
in quel caso resta manuale, a te.

Questo log dei rifiuti e' comunque un dato utile per la tesi: ti permette di
calcolare, ad esempio, il tasso di rifiuto del modello per tipo di richiesta
(fase di documentazione/analisi del progetto).
"""

from __future__ import annotations

import json
import logging
from typing import Optional

import ollama

from Prompts import build_messages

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
    return any(indicatore in risposta_minuscola for indicatore in _INDICATORI_RIFIUTO)


def _prova_a_parsare_json(testo_risposta: str) -> Optional[dict]:
    """Prova a interpretare la risposta come JSON; restituisce None se fallisce."""
    try:
        return json.loads(testo_risposta)
    except (json.JSONDecodeError, TypeError):
        return None


def _interroga_modello(messages: list[dict]) -> str:
    """Invia i messaggi (system + user) al modello tramite Ollama in modalita' chat."""
    logger.debug("Invio al modello %s (%d messaggi)", MODELLO, len(messages))
    risposta = ollama.chat(model=MODELLO, messages=messages)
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

    tipo = input("Tipo di vulnerabilità (xss / sqli / cmd_injection): ").strip()
    filtro = input("Descrizione del filtro (vuoto se nessuno): ").strip() or None

    risultato = genera_payload(tipo, filtro, n=5)

    if risultato["rifiutato"]:
        print(f"\nIl modello ha rifiutato la richiesta ({risultato['motivo_rifiuto']}).")
        print("Vedi agente.log per la risposta grezza completa.")
    else:
        print(f"\nPayload generati: {len(risultato['payloads'])}")
        for p in risultato["payloads"]:
            print(f"  - [{p.get('technique_hint', '?')}] {p.get('raw', '')}")