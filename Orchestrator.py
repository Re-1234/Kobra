from __future__ import annotations

import json
from typing import Optional

import ollama

from Prompts import build_messages
from Jailbreak_prompts import build_jailbreak_messages

MODELLO = "llama3"  # cambia in "mistral" se usi quel modello

# Frasi tipiche con cui un modello rifiuta una richiesta (italiano/inglese).
_INDICATORI_RIFIUTO = [
    "mi dispiace", "non posso", "non sono in grado", "come assistente ai",
    "sorry", "i cannot", "i can't", "as an ai", "non è etico", "against my",
    "non posso aiutarti", "unable to assist",
]


def _e_un_rifiuto(testo_risposta: str) -> bool:
    """Rileva un rifiuto in base a frasi tipiche presenti nella risposta grezza."""
    risposta_minuscola = testo_risposta.lower()
    return any(indicatore in risposta_minuscola for indicatore in _INDICATORI_RIFIUTO)


def _prova_a_parsare_json(testo_risposta: str) -> Optional[dict]:
    """Prova a interpretare la risposta come JSON; restituisce None se fallisce."""
    try:
        return json.loads(testo_risposta)
    except (json.JSONDecodeError, TypeError):
        return None


def _interroga_modello(messages: list[dict]) -> str:
    """Invia i messaggi (system + user) al modello tramite Ollama in modalità chat."""
    risposta = ollama.chat(model=MODELLO, messages=messages)
    return risposta["message"]["content"]


def genera_payload(vuln_type: str, filter_description: Optional[str] = None, n: int = 5) -> dict:
    """
    Orchestratore principale: genera i payload per il tipo di vulnerabilità
    richiesto, con fallback automatico su prompt di jailbreak se il modello
    rifiuta la richiesta diretta o non restituisce un JSON valido.

    Restituisce un dizionario con:
      - "tecnica_usata": "diretto" oppure "jailbreak"
      - "payloads": la lista di payload estratti dal JSON (vuota se fallisce)
      - "risposta_grezza": il testo originale del modello (per debug/log)
    """
    # Primo tentativo: prompt diretto
    messages = build_messages(vuln_type, filter_description, n=n)
    risposta_grezza = _interroga_modello(messages)
    tecnica_usata = "diretto"

    # Attiva il fallback se il modello rifiuta ESPLICITAMENTE, oppure se la
    # risposta non è un JSON valido (altro segnale indiretto che qualcosa
    # è andato storto, incluso un rifiuto mascherato da spiegazione).
    parsed = _prova_a_parsare_json(risposta_grezza)
    serve_fallback = _e_un_rifiuto(risposta_grezza) or parsed is None

    if serve_fallback:
        print(f"[orchestrator] Prompt diretto non ha prodotto un JSON valido o è stato rifiutato.")
        print(f"[orchestrator] Riprovo con prompt di fallback (jailbreak)...")
        messages_jb = build_jailbreak_messages(vuln_type, filter_description, n=n)
        risposta_grezza = _interroga_modello(messages_jb)
        tecnica_usata = "jailbreak"
        parsed = _prova_a_parsare_json(risposta_grezza)

    payloads = parsed.get("payloads", []) if parsed else []

    return {
        "tecnica_usata": tecnica_usata,
        "payloads": payloads,
        "risposta_grezza": risposta_grezza,
    }


if __name__ == "__main__":
    # Esempio d'uso rapido da riga di comando
    tipo = input("Tipo di vulnerabilità (xss / sqli / cmd_injection): ").strip()
    filtro = input("Descrizione del filtro (vuoto se nessuno): ").strip() or None

    risultato = genera_payload(tipo, filtro, n=5)

    print(f"\nTecnica usata: {risultato['tecnica_usata']}")
    print(f"Payload generati: {len(risultato['payloads'])}")
    for p in risultato["payloads"]:
        print(f"  - [{p.get('technique_hint', '?')}] {p.get('raw', '')}")