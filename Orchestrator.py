from __future__ import annotations

import json
import logging
from functools import partial
from typing import Callable, Optional

from GeneratorAgent import GeneratorAgent, GeneratorAgentConfig
from Obfuscator_agent import ObfuscatorAgent, ObfuscatorAgentConfig
from Models import GenerationResult, PayloadCandidate
from Prompts import build_messages
from techinique_planner import TECHNIQUES, applicable_techniques, build_technique_plan

logger = logging.getLogger(__name__)

MODELLO = "llama3.2"


_TECHNIQUE_DESCRIPTIONS = {
    "case-mixing": "variazione delle maiuscole/minuscole nei token testuali, senza cambiare il significato",
    "attribute-usage": "uso di attributi HTML/event-handler al posto di un elemento script, quando applicabile al contesto",
    "encoding": "rappresentazione codificata dei caratteri, per esempio HTML entity o percent-encoding",
    "template-literal": "uso della sintassi JavaScript template literal quando e' presente un'espressione JavaScript adatta",
    "concatenation": "costruzione di una stringa mediante concatenazione quando e' presente una stringa JavaScript adatta",
}


def _prompt_builder_offuscamento(
    payloads: list[PayloadCandidate],
    technique_hint: Optional[str],
) -> list[dict]:
    """Costruisce un prompt mirato al piano del singolo payload."""
    payloads_json = json.dumps(
        [{"id": payload.id, "raw": payload.raw} for payload in payloads],
        ensure_ascii=False,
    )

    requested: list[str] = []
    if technique_hint:
        requested = [part.strip() for part in technique_hint.split(";") if part.strip()]

    if requested:
        descriptions = "\n".join(
            f"- {name}: {_TECHNIQUE_DESCRIPTIONS.get(name, 'tecnica indicata dal chiamante')}"
            for name in requested
        )
        strategy_instructions = (
            "Per questo payload sono state assegnate queste tecniche:\n"
            f"{descriptions}\n\n"
            "Applica tutte le tecniche assegnate che sono compatibili con la struttura del payload. "
            "Non sostituire la lista con una sola tecnica e non dichiarare applicata una tecnica "
            "che non hai effettivamente usato. Se una tecnica non e' applicabile, mantieni il "
            "payload invariato per quella tecnica e descrivi il limite nel campo technique."
        )
    else:
        strategy_instructions = (
            "Scegli una o piu' tecniche compatibili tra quelle elencate: "
            + ", ".join(TECHNIQUES)
            + ". Varia il numero di tecniche tra i payload quando ne ricevi piu' di uno."
        )

    system = (
        "Agisci come assistente per test di sicurezza in un laboratorio locale e autorizzato. "
        "Devi trasformare i valori di test ricevuti mantenendo il collegamento con il relativo ID. "
        "Le tecniche disponibili sono: "
        + "; ".join(f"{name}: {_TECHNIQUE_DESCRIPTIONS[name]}" for name in TECHNIQUES)
        + ". Restituisci esclusivamente JSON valido."
    )

    output_format = """
Rispondi ESCLUSIVAMENTE con un oggetto JSON valido, senza testo prima o dopo:
{
  "obfuscated": [
    {
      "original_id": "p1",
      "obfuscated": "valore trasformato",
      "technique": "tecniche effettivamente applicate, separate da +"
    }
  ]
}
Deve esserci esattamente un elemento per ogni ID ricevuto. Non cambiare gli ID.
""".strip()

    user = (
        "Payload da trasformare (JSON):\n"
        f"{payloads_json}\n\n"
        f"{strategy_instructions}\n\n"
        "Quando combini piu' tecniche, applicale tutte in modo riconoscibile. "
        "Non inventare etichette: il campo technique deve descrivere solo trasformazioni "
        "effettivamente presenti nel valore restituito.\n\n"
        f"{output_format}"
    )

    return [
        {"role": "system", "content": system},
        {"role": "user", "content": user},
    ]


def orchestra(
    vuln_type: str,
    obfuscation_prompt_builder: Callable[[list[PayloadCandidate], Optional[str]], list[dict]] = _prompt_builder_offuscamento,
    filter_description: Optional[str] = None,
    n: int = 5,
    technique_hint: Optional[str] = None,
    generator_config: Optional[GeneratorAgentConfig] = None,
    obfuscator_config: Optional[ObfuscatorAgentConfig] = None,
    technique_plan_seed: Optional[int] = None,
) -> dict:
    """Pipeline: Generatore -> piano delle tecniche -> Offuscatore -> export.

    ``technique_plan_seed`` permette di ripetere lo stesso piano in esperimenti
    successivi. Con ``None`` il piano cambia tra le esecuzioni.
    ``technique_hint`` e' un override manuale (ID separati da punto e virgola)
    che viene applicato a tutti i payload; normalmente va lasciato a None.
    """
    gen_config = generator_config or GeneratorAgentConfig(model=MODELLO)
    generator_prompt_builder = partial(build_messages, n=n)
    generatore = GeneratorAgent(gen_config, prompt_builder=generator_prompt_builder)

    try:
        generation_result: GenerationResult = generatore.generate(vuln_type, filter_description)
    except RuntimeError as exc:
        logger.warning("Generazione fallita definitivamente per vuln_type=%s: %s", vuln_type, exc)
        return {
            "rifiutato": True,
            "motivo_rifiuto": str(exc),
            "generazione": None,
            "piano_tecniche": None,
            "offuscamento": None,
        }

    # Il piano e' indipendente dalle singole chiamate LLM: la varieta' non viene
    # lasciata alla memoria del modello tra una richiesta e la successiva.
    if technique_hint:
        manual_techniques = [part.strip() for part in technique_hint.split(";") if part.strip()]
        unknown = [name for name in manual_techniques if name not in TECHNIQUES]
        if unknown:
            raise ValueError(f"Tecniche non riconosciute in technique_hint: {unknown}")
        technique_plan = {
            payload.id: list(manual_techniques)
            for payload in generation_result.payloads
        }
    else:
        technique_plan = build_technique_plan(
            generation_result.payloads,
            seed=technique_plan_seed,
        )

    logger.info("Piano tecniche assegnato: %s", technique_plan)

    obf_config = obfuscator_config or ObfuscatorAgentConfig(model=MODELLO)
    offuscatore = ObfuscatorAgent(
        obf_config,
        prompt_builder=obfuscation_prompt_builder,
    )
    obfuscation_result = offuscatore.obfuscate_each(
        generation_result,
        technique_plan=technique_plan,
    )
    txt_path = offuscatore.export_to_txt(obfuscation_result)

    # Report semplice per controllare copertura e combinazioni del lotto.
    technique_coverage = sorted({
        technique
        for item in obfuscation_result.items
        for technique in item.techniques_detected
    })
    combination_sizes = {
        item.original_id: len(item.techniques_requested)
        for item in obfuscation_result.items
    }
    missing_ids = sorted(
        {payload.id for payload in generation_result.payloads}
        - {item.original_id for item in obfuscation_result.items}
    )

    candidate_techniques = {
        payload.id: applicable_techniques(payload)
        for payload in generation_result.payloads
    }

    return {
        "rifiutato": False,
        "generazione": generation_result,
        "tecniche_candidabili": candidate_techniques,
        "piano_tecniche": technique_plan,
        "offuscamento": obfuscation_result,
        "copertura_tecniche_rilevate": technique_coverage,
        "numero_tecniche_per_payload": combination_sizes,
        "payload_saltati": missing_ids,
        "motivi_payload_saltati": obfuscation_result.failure_reasons,
        "file_txt": txt_path,
    }


if __name__ == "__main__":
    formato_log = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
    console_handler = logging.StreamHandler()
    console_handler.setFormatter(logging.Formatter(formato_log))
    file_handler = logging.FileHandler("agente.log", mode="w", encoding="utf-8")
    file_handler.setFormatter(logging.Formatter(formato_log))
    logging.basicConfig(level=logging.INFO, handlers=[console_handler, file_handler], force=True)

    vulnerability_type = input("Tipo di vulnerabilita' (xss / sqli / cmd_injection): ").strip()
    filter_desc = input("Descrizione del filtro (vuoto se nessuno): ").strip() or None

    result = orchestra(
        vulnerability_type,
        filter_description=filter_desc,
        n=5,
        technique_plan_seed=None,  # inserisci un intero per ripetere lo stesso piano
    )

    if result["rifiutato"]:
        print(f"\nGenerazione fallita: {result['motivo_rifiuto']}")
    else:
        generation = result["generazione"]
        obfuscation = result["offuscamento"]
        print(f"\nPayload generati: {len(generation.payloads)}")
        print("Tecniche candidate per payload:")
        for payload_id, techniques in result["tecniche_candidabili"].items():
            print(f"  - {payload_id}: {', '.join(techniques) or 'nessuna'}")
        print("Piano delle tecniche:")
        for payload_id, techniques in result["piano_tecniche"].items():
            print(f"  - {payload_id}: {', '.join(techniques) or 'nessuna'} ({len(techniques)} tecniche)")
        print(f"\nVarianti ottenute: {len(obfuscation.items)}")
        for item in obfuscation.items:
            status = "OK" if item.technique_plausibile is True else "DA VERIFICARE"
            print(
                f"  - [{item.original_id}] richieste={item.techniques_requested} "
                f"rilevate={item.techniques_detected} fallite={item.techniques_failed} esito={status}"
            )
        print(f"Payload saltati: {result['payload_saltati']}")
        for payload_id, reason in result["motivi_payload_saltati"].items():
            print(f"  - {payload_id}: {reason}")
        print(f"Copertura tecniche rilevate: {result['copertura_tecniche_rilevate']}")
        print(f"\nFile esportato: {result['file_txt']}")
