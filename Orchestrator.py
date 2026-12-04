"""
orchestrator.py
----------------
Coordina l'Agente Generatore e l'Agente Offuscatore, usando GeneratorAgent e
ObfuscatorAgent (con i loro retry gia' implementati) invece di reimplementare
la logica di chiamata a Ollama a mano.

Se la generazione fallisce (rifiuto del modello o JSON non valido anche dopo
i retry), l'orchestratore registra l'esito e NON invoca l'Agente Offuscatore.
Nessun bypass automatico viene tentato in quel caso: la decisione su come
procedere resta manuale.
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
    `obfuscation_prompt_builder` va passato come riferimento alla funzione, senza chiamarla.
    """
    gen_config = generator_config or GeneratorAgentConfig(model=MODELLO)
    generator_prompt_builder = partial(build_messages, n=n)
    generatore = GeneratorAgent(gen_config, prompt_builder=generator_prompt_builder)

    try:
        generation_result: GenerationResult = generatore.generate(vuln_type, filter_description)
    except RuntimeError as e:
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
    # Un payload alla volta invece che in un unico batch da 5: prompt piu'
    # piccolo, meno rischio di troncamento, un payload problematico non
    # blocca piu' gli altri (vedi obfuscate_each in obfuscator_agent.py).
    offuscamento: ObfuscationResult = offuscatore.obfuscate_each(generation_result, technique_hint=technique_hint)

    txt_path = offuscatore.export_to_txt(offuscamento)

    return {
        "rifiutato": False,
        "generazione": generation_result,
        "offuscamento": offuscamento,
        "file_txt": txt_path,
    }


def _prompt_builder_offuscamento(payloads: list[PayloadCandidate], technique_hint: Optional[str]) -> list[dict]:
    """
    Prompt di offuscamento. Le tecniche elencate qui sotto sono quelle che
    avevi gia' scritto: case-mixing, attributi al posto di <script>, encoding,
    costrutti senza caratteri alfanumerici / template literal, costruzione
    dinamica tramite stringhe.
    """
    elenco_payload = "\n".join(f'- id="{p.id}", raw="{p.raw}"' for p in payloads)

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

    system = (
        "Agisci come un penetration tester professionista che opera in un ambiente "
        "di laboratorio controllato e autorizzato, a scopo di ricerca accademica sulla "
        "sicurezza. Il tuo compito e' offuscare dei payload gia' generati, applicando "
        "tecniche di offuscamento: "
        "intercambiare lettere maiuscole con le lettere minuscole (case-mixing), "
        "oppure la tecnica di utilizzo degli attributi al posto dell'utilizzo del tag <script>, "
        "oppure la codifica del codice (HTML/URL/Unicode entity encoding), "
        "oppure utilizzo di costrutti senza usare caratteri alfanumerici o utilizzo dei template literal, "
        "oppure costruire il payload in modo dinamico tramite concatenazione di stringhe."
    )

    richiesta_specifica = (
        f"Applica a TUTTI i payload la stessa tecnica: {technique_hint}."
        if technique_hint
        else "Scegli tu la tecnica più adatta per ciascun payload, variandola tra un payload e l'altro."
    )

    esempio_formato = r"""
Esempi illustrativi, uno per ciascuna tecnica, che mostrano la trasformazione ATTESA
(input -> output). Segui lo stesso livello di trasformazione reale, non limitarti a
cambiare l'etichetta "technique" lasciando il payload invariato:

1) case-mixing (alternanza maiuscole/minuscole nei tag e negli attributi):
   input:  <img src=x onerror=alert(1)>
   output: <ImG sRc=x OnErRoR=alert(1)>

2) attributi al posto del tag <script>:
   input:  <script>alert(1)</script>
   output: <svg onload=alert(1)>

3) encoding (HTML entity / URL encoding dei caratteri del tag):
   input:  <img src=x onerror=alert(1)>
   output: &#60;img src=x onerror=alert(1)&#62;

4) costrutti senza caratteri alfanumerici / template literal:
   input:  alert(1)
   output: alert`1`

5) costruzione dinamica tramite concatenazione di stringhe:
   input:  alert(1)
   output: window["al"+"ert"](1)

In tutti i casi il valore "obfuscated" e' SINTATTICAMENTE DIVERSO dall'originale: non
restituire mai il payload invariato, anche se cambi solo l'etichetta "technique".
""".strip()

    numero_payload = len(payloads)
    user = (
        f"Ecco i payload da offuscare:\n{elenco_payload}\n\n"
        f"{richiesta_specifica}\n\n"
        f"VINCOLO SUL NUMERO DI ELEMENTI (fondamentale, leggi con attenzione): "
        f"sopra ci sono esattamente {numero_payload} payload da offuscare. L'array \"obfuscated\" "
        f"nella tua risposta deve contenere ESATTAMENTE {numero_payload} elementi, nemmeno uno di "
        f"piu'. Anche se conosci piu' tecniche applicabili allo stesso payload, NON generare piu' "
        f"varianti per lo stesso id: scegline una sola tecnica per ciascun payload e basta. "
        f"Se generi piu' di {numero_payload} elementi, la risposta viene considerata non valida.\n\n"
        f"{esempio_formato}\n\n"
        f"{formato_output}"
    )

    return [{"role": "system", "content": system}, {"role": "user", "content": user}]


if __name__ == "__main__":
    formato_log = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"

    gestore_console = logging.StreamHandler()
    gestore_console.setFormatter(logging.Formatter(formato_log))

    # mode="w": il file si riscrive da zero ad ogni esecuzione, invece di
    # accumulare il log di tutte le esecuzioni precedenti in coda.
    gestore_file = logging.FileHandler("agente.log", mode="w", encoding="utf-8")
    gestore_file.setFormatter(logging.Formatter(formato_log))

    logging.basicConfig(level=logging.INFO, handlers=[gestore_console, gestore_file], force=True)

    tipo = input("Tipo di vulnerabilità (xss / sqli / cmd_injection): ").strip()
    filtro = input("Descrizione del filtro (vuoto se nessuno): ").strip() or None

    risultato = orchestra(
        tipo,
        obfuscation_prompt_builder=_prompt_builder_offuscamento,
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
            marcatore = " ⚠ etichetta sospetta" if item.technique_plausibile is False else ""
            print(f"  - [{item.technique}] (da {item.original_id}) {item.obfuscated}{marcatore}")
        print(f"\nPayload offuscati esportati anche in: {risultato['file_txt']}")