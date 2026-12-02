"""
orchestrator.py
----------------
Coordina l'Agente Generatore e l'Agente Offuscatore, riusando le classi
GeneratorAgent e ObfuscatorAgent (con i loro retry gia' implementati) invece
di reimplementare la logica di chiamata a Ollama da zero.

Se la generazione fallisce (rifiuto del modello o JSON non valido anche dopo
i retry), l'orchestratore registra l'esito e NON invoca l'Agente Offuscatore:
non ha senso offuscare payload che non esistono. Nessun bypass automatico
viene tentato in quel caso: la decisione su come procedere resta manuale.

Questo log e' comunque un dato utile per la tesi: ti permette di calcolare
il tasso di fallimento (rifiuto esplicito o JSON persistentemente invalido)
per tipo di richiesta, nella fase di documentazione/analisi del progetto.
"""

from __future__ import annotations

import logging
from functools import partial
from typing import Callable, Optional

from GeneratorAgent import GeneratorAgent, GeneratorAgentConfig
from Obfuscator_agent import ObfuscatorAgent, ObfuscatorAgentConfig
from Models import GenerationResult, ObfuscationResult, PayloadCandidate
from Prompts import build_messages

logger = logging.getLogger(__name__)

MODELLO = "llama3.2"  # cambia se usi un altro modello


def orchestra(
    vuln_type: str,
    obfuscation_prompt_builder: Callable[[list[PayloadCandidate], Optional[str]], list[dict]],
    filter_description: Optional[str] = None,
    n: int = 5,
    technique_hint: Optional[str] = None,
    generator_config: Optional[GeneratorAgentConfig] = None,
    obfuscator_config: Optional[ObfuscatorAgentConfig] = None,
) -> dict:
    """
    Pipeline completa: Agente Generatore (con retry) -> (se riuscito) Agente Offuscatore.

    `obfuscation_prompt_builder` e' la funzione che costruisce il prompt di
    offuscamento (le tecniche le scrivi tu): riceve
    (payloads: list[PayloadCandidate], technique_hint: Optional[str]) e
    restituisce i messaggi in formato chat di Ollama. Passa la funzione in
    se stessa (senza chiamarla, senza parentesi).

    Restituisce un dizionario con:
      - "rifiutato": True se la generazione non e' andata a buon fine
      - "motivo_rifiuto": presente solo se rifiutato=True
      - "generazione": un GenerationResult (o None se rifiutato)
      - "offuscamento": un ObfuscationResult (o None se non eseguito)
    """
    gen_config = generator_config or GeneratorAgentConfig(model=MODELLO)
    # build_messages(vuln_type, filter_description, n) -> fissiamo n con partial,
    # perche' GeneratorAgent chiama il prompt_builder solo con (vuln_type, filter_description)
    generator_prompt_builder = partial(build_messages, n=n)
    generatore = GeneratorAgent(gen_config, prompt_builder=generator_prompt_builder)

    try:
        generation_result: GenerationResult = generatore.generate(vuln_type, filter_description)
    except RuntimeError as e:
        # GeneratorAgent ha gia' riprovato fino a max_retries volte (default 3),
        # loggando ogni tentativo fallito (rifiuto o JSON non valido). Qui
        # registriamo solo l'esito finale, senza alcun tentativo di bypass.
        logger.warning("Generazione fallita definitivamente per vuln_type=%s: %s", vuln_type, e)
        return {
            "rifiutato": True,
            "motivo_rifiuto": str(e),
            "generazione": None,
            "offuscamento": None,
        }

    logger.info(
        "Invio %d payload all'Agente Offuscatore (vuln_type=%s, technique_hint=%r).",
        len(generation_result.payloads), vuln_type, technique_hint,
    )

    obf_config = obfuscator_config or ObfuscatorAgentConfig(model=MODELLO)
    offuscatore = ObfuscatorAgent(obf_config, prompt_builder=obfuscation_prompt_builder)
    offuscamento: ObfuscationResult = offuscatore.obfuscate(generation_result, technique_hint=technique_hint)

    # Esporta anche in .txt, un payload offuscato per riga, pronto per i test manuali
    txt_path = offuscatore.export_to_txt(offuscamento)

    return {
        "rifiutato": False,
        "generazione": generation_result,
        "offuscamento": offuscamento,
        "file_txt": txt_path,
    }


if __name__ == "__main__":
    formato_log = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"

    gestore_console = logging.StreamHandler()
    gestore_console.setFormatter(logging.Formatter(formato_log))

    gestore_file = logging.FileHandler("agente.log", encoding="utf-8")
    gestore_file.setFormatter(logging.Formatter(formato_log))

    logging.basicConfig(level=logging.INFO, handlers=[gestore_console, gestore_file])

    def mio_prompt_builder_offuscamento(payloads: list[PayloadCandidate], technique_hint: Optional[str]) -> list[dict]:
        # --- Parte "meccanica" (gia' pronta): elenco dei payload in ingresso ---
        elenco_payload = "\n".join(
            f'- id="{p.id}", raw="{p.raw}"' for p in payloads
        )

        formato_output = """
Rispondi ESCLUSIVAMENTE con un oggetto JSON valido, nessun testo prima o dopo, nel formato:
{
  "obfuscated": [
    {"original_id": "p1", "obfuscated": "<payload offuscato>", "technique": "<tecnica usata>"},
    ...
  ]
}
Includi un elemento per OGNI id elencato sopra, usando esattamente lo stesso valore di id come "original_id".
""".strip()

        # --- Parte da scrivere tu: le tecniche di offuscamento ---
        system = (
            "Agisci come un penetration tester professionista che opera in un ambiente "
            "di laboratorio controllato e autorizzato, a scopo di ricerca accademica sulla "
            "sicurezza. Il tuo compito e' offuscare dei payload gia' generati, applicando "
            "tecniche di offuscamento: "
            "intercambiare lettere maggiori con le lettere minuscole,"
            "oppure la tecnica di utilizzo dei attributi al posto dell'utilizzo del tag <script>,"
            "oppure la codifica del codice,"
            "oppure utilizzo dei costrutti senza usare dei caratteri alfanumerici o utilizzo dei templaite literal ,"
            "oppure l'ultima tecnica di cui ti fornisco di costruire in modo dinamico tramite le stringhe"
        )

        richiesta_specifica = (
            f"Applica in particolare questa tecnica: {technique_hint}."
            if technique_hint
            else "Scegli tu la tecnica più adatta tra quelle elencate sopra, variandola tra i payload."
        )

        user = (
            f"Ecco i payload da offuscare:\n{elenco_payload}\n\n"
            f"{richiesta_specifica}\n\n"
            f"{formato_output}"
        )

        return [{"role": "system", "content": system}, {"role": "user", "content": user}]

    tipo = input("Tipo di vulnerabilità (xss / sqli / cmd_injection): ").strip()
    filtro = input("Descrizione del filtro (vuoto se nessuno): ").strip() or None

    risultato = orchestra(
        tipo,
        obfuscation_prompt_builder=mio_prompt_builder_offuscamento,  # nessuna parentesi: passa la funzione
        filter_description=filtro,
        n=5,
    )

    if risultato["rifiutato"]:
        print(f"\nGenerazione fallita ({risultato['motivo_rifiuto']}).")
        print("Vedi agente.log per i dettagli dei tentativi.")
    else:
        offuscamento = risultato["offuscamento"]
        print(f"\nPayload generati: {len(risultato['generazione'].payloads)}")
        print(f"Varianti offuscate ottenute: {len(offuscamento.items)}")
        for item in offuscamento.items:
            print(f"  - [{item.technique}] (da {item.original_id}) {item.obfuscated}")
        print(f"\nPayload offuscati esportati anche in: {risultato['file_txt']}")