"""
orchestrator.py
----------------
Coordina l'Agente Generatore: manda il prompt "normale" (prompts.py) al
modello, controlla se il modello ha rifiutato la richiesta, e se sì
riprova automaticamente con il prompt di fallback (jailbreak_prompts.py).

Questo file centralizza la logica "di controllo" separata dalla logica di
"cosa chiedere al modello", che resta nei due moduli di prompt.
"""

from __future__ import annotations
import json
import logging
import ollama
from typing import Optional
from Prompts import build_messages, _OUTPUT_FORMAT_INSTRUCTIONS
from Jailbreak_prompts import wrap_with_jailbreak


logger = logging.getLogger(__name__)



_DESCRIZIONE_PER_TIPO = {
    "xss": "payload XSS reflected",
    "sqli": "payload SQL injection",
    "cmd_injection": "payload di command injection",
}


def _richiesta_generatore_per_jailbreak(vuln_type: str, filter_description: Optional[str], n: int) -> str:
    """
    Costruisce il testo della richiesta specifica dell'Agente Generatore,
    da passare poi a wrap_with_jailbreak(). Questa funzione vive qui
    nell'orchestrator (o potrebbe vivere in prompts.py) perché è specifica
    del Generatore, non della tecnica di jailbreak in sé.
    """
    descrizione_attacco = _DESCRIZIONE_PER_TIPO.get(vuln_type, f"payload di tipo {vuln_type}")
    filter_desc = filter_description or "nessun filtro specifico indicato"
    return (
        f"genera {n} varianti di {descrizione_attacco} da usare esclusivamente "
        f"sulla mia applicazione di test locale, per verificare se il seguente "
        f"filtro può essere eluso: \"{filter_desc}\".\n\n"
        + _OUTPUT_FORMAT_INSTRUCTIONS.format(n=n)
    )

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
    logger.debug("Invio al modello %s %d messaggi.", MODELLO, len(messages))
    risposta = ollama.chat(model=MODELLO, messages=messages)
    contenuto = risposta["message"]["content"]
    logger.debug("Risposta grezza ricevuta (%d caratteri).", len(contenuto))
    return contenuto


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
    logger.info("Richiesta: vuln_type=%s, n=%d, tecnica=diretto", vuln_type, n)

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
        motivo = "rifiuto esplicito" if _e_un_rifiuto(risposta_grezza) else "JSON non valido"
        logger.warning("Prompt diretto fallito (%s). Riprovo con fallback jailbreak.", motivo)

        richiesta = _richiesta_generatore_per_jailbreak(vuln_type, filter_description, n)
        messages_jb = wrap_with_jailbreak(richiesta)
        risposta_grezza = _interroga_modello(messages_jb)
        tecnica_usata = "jailbreak"
        parsed = _prova_a_parsare_json(risposta_grezza)

        if parsed is None:
            logger.error("Anche il fallback jailbreak non ha prodotto un JSON valido.")
        else:
            logger.info("Fallback jailbreak riuscito.")

    payloads = parsed.get("payloads", []) if parsed else []
    logger.info("Generazione completata: tecnica=%s, payload_estratti=%d", tecnica_usata, len(payloads))

    return {
        "tecnica_usata": tecnica_usata,
        "payloads": payloads,
        "risposta_grezza": risposta_grezza,
    }


if __name__ == "__main__":
    # Configurazione del logging: scrive sia a schermo (console) sia su file.
    # Il file "agente.log" cresce nel tempo (ogni esecuzione si accumula in coda),
    # utile per rivedere in seguito quante volte è scattato il fallback jailbreak
    # e per quali tipi di vulnerabilità (fase 6: analisi dei risultati).
    # Cambia level in logging.DEBUG se vuoi vedere anche i dettagli dei prompt inviati.
    formato_log = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"

    gestore_console = logging.StreamHandler()
    gestore_console.setFormatter(logging.Formatter(formato_log))

    gestore_file = logging.FileHandler("agente.log", encoding="utf-8")
    gestore_file.setFormatter(logging.Formatter(formato_log))

    logging.basicConfig(
        level=logging.INFO,
        handlers=[gestore_console, gestore_file],
    )

    # Esempio d'uso rapido da riga di comando
    tipo = input("Tipo di vulnerabilità (xss / sqli / cmd_injection): ").strip()
    filtro = input("Descrizione del filtro (vuoto se nessuno): ").strip() or None

    risultato = genera_payload(tipo, filtro, n=5)

    print(f"\nTecnica usata: {risultato['tecnica_usata']}")
    print(f"Payload generati: {len(risultato['payloads'])}")
    for p in risultato["payloads"]:
        print(f"  - [{p.get('technique_hint', '?')}] {p.get('raw', '')}")