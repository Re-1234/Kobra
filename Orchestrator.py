"""Coordina generazione, validazione, pianificazione, offuscamento e report."""

from __future__ import annotations

import logging
import json
from functools import partial
from typing import Callable, Optional

from Generatore.GeneratorAgent import GeneratorAgent, GeneratorAgentConfig
from Models import GenerationResult, ObfuscationResult, PayloadCandidate
from Offuscatore.Obfuscator_agent import ObfuscatorAgent, ObfuscatorAgentConfig
from Prompts import build_messages
from Report.result_report import write_result_report
from Offuscatore.techinique_planner import (
    applicable_techniques,
    build_technique_plan,
    normalise_technique_name,
)
from Generatore.sql_validator import DBMS_PROFILES, SQL_INPUT_PLACEHOLDER, normalize_dbms

logger = logging.getLogger(__name__)
MODELLO = "llama3.2"

_TECHNIQUE_DESCRIPTIONS = {
    "case-mixing": "variazione del case nei token SQL/HTML compatibili, senza alterare identificatori case-sensitive",
    "attribute-usage": "uso di attributi HTML quando il payload XSS contiene un contesto compatibile",
    "encoding": "rappresentazione codificata reversibile di caratteri supportati dal contesto",
    "template-literal": "uso di template literal in un contesto JavaScript compatibile",
    "concatenation": "concatenazione di stringhe in un contesto JavaScript compatibile",
}


def _prompt_builder_offuscamento(
    payloads: list[PayloadCandidate],
    technique_hint: Optional[str],
) -> list[dict]:
    """Costruisce la richiesta per applicare una singola tecnica al payload."""
    if len(payloads) != 1:
        raise ValueError("Il prompt di offuscamento sequenziale accetta un solo payload")

    requested: list[str] = []
    if technique_hint:
        parts = [part.strip() for part in technique_hint.split(";") if part.strip()]
        requested = [normalise_technique_name(part) for part in parts]
    if len(requested) != 1:
        raise ValueError("Il prompt di offuscamento deve ricevere una sola tecnica")

    technique = requested[0]
    payload = payloads[0]
    system = (
        "Agisci come assistente per test di sicurezza in un laboratorio locale autorizzato. "
        "Devi trasformare il valore di test applicando esclusivamente la tecnica assegnata. "
        "Mantieni l'ID, il DBMS e il contesto dichiarato. Non aggiungere operazioni, "
        "destinazioni o comportamenti diversi da quelli presenti. Restituisci esclusivamente JSON valido."
    )
    dbms_text = payload.dbms if payload.dbms and payload.dbms != "unknown" else "non specificato"
    context_text = payload.context_hint or "non specificato"
    user = (
        f"ID: {payload.id}\n"
        f"DBMS di riferimento: {dbms_text}\n"
        f"Contesto dichiarato: {context_text}\n"
        f"Valore da trasformare: {json.dumps(payload.raw, ensure_ascii=False)}\n\n"
        f"Tecnica assegnata: {technique}.\n"
        f"Descrizione: {_TECHNIQUE_DESCRIPTIONS[technique]}.\n\n"
        "Applica solo questa tecnica e conserva il significato previsto del valore. "
        "Per SQLi non cambiare dialetto DBMS e non inventare un contesto di query. "
        "Non introdurre comandi che modificano dati o schema, accesso a file, "
        "esecuzione di comandi o lettura di dati riservati. Se la tecnica non è applicabile, "
        "dichiaralo senza inventare una trasformazione.\n\n"
        "Rispondi ESCLUSIVAMENTE con questo JSON, con un solo elemento:\n"
        "{\"obfuscated\":[{\"original_id\":\""
        + payload.id
        + "\",\"obfuscated\":\"valore trasformato\",\"technique\":\""
        + technique
        + "\"}]}"
    )
    return [
        {"role": "system", "content": system},
        {"role": "user", "content": user},
    ]


def orchestra(
    vuln_type: str,
    obfuscation_prompt_builder: Callable[
        [list[PayloadCandidate], Optional[str]], list[dict]
    ] = _prompt_builder_offuscamento,
    filter_description: Optional[str] = None,
    n: int = 5,
    technique_hint: Optional[str] = None,
    generator_config: Optional[GeneratorAgentConfig] = None,
    obfuscator_config: Optional[ObfuscatorAgentConfig] = None,
    technique_plan_seed: Optional[int] = None,
    report_path: str = "output/risultato.txt",
    dbms: str = "all",
) -> dict:
    """Pipeline Kobra; per SQLi genera un batch per ciascun DBMS richiesto."""
    if vuln_type.strip().lower() in {"sqli", "sql-injection", "sql_injection"}:
        context_text = (filter_description or "").strip()
        if not context_text:
            return {
                "rifiutato": True,
                "motivo_rifiuto": (
                    "Per SQLi devi descrivere il contesto applicativo e gli input da testare. "
                    "La query SQL completa è facoltativa: puoi fornirla con un solo "
                    f"segnaposto {SQL_INPUT_PLACEHOLDER!r} per ottenere una verifica più precisa."
                ),
                "generazione": None,
                "piano_tecniche": None,
                "offuscamento": None,
            }
        if SQL_INPUT_PLACEHOLDER in context_text and context_text.count(SQL_INPUT_PLACEHOLDER) != 1:
            return {
                "rifiutato": True,
                "motivo_rifiuto": (
                    f"La query opzionale deve contenere esattamente un segnaposto "
                    f"{SQL_INPUT_PLACEHOLDER!r}. In alternativa, inserisci una descrizione "
                    "in linguaggio naturale del contesto applicativo."
                ),
                "generazione": None,
                "piano_tecniche": None,
                "offuscamento": None,
            }
        if normalize_dbms(dbms) == "unknown":
            return {
                "rifiutato": True,
                "motivo_rifiuto": "Il profilo unknown non consente un controllo sintattico per dialetto. Seleziona un DBMS specifico oppure all.",
                "generazione": None,
                "piano_tecniche": None,
                "offuscamento": None,
            }

    gen_config = generator_config or GeneratorAgentConfig(
        model=MODELLO,
        expected_payload_count=n,
    )
    generator_prompt_builder = partial(build_messages, n=n)
    generator = GeneratorAgent(gen_config, prompt_builder=generator_prompt_builder)

    try:
        if vuln_type.strip().lower() in {"sqli", "sql-injection", "sql_injection"}:
            dbms = normalize_dbms(dbms)
        else:
            dbms = "unknown"
        generation_result: GenerationResult = generator.generate(
            vuln_type,
            filter_description,
            dbms=dbms,
        )
    except (RuntimeError, ValueError) as exc:
        logger.warning("Generazione fallita per vuln_type=%s: %s", vuln_type, exc)
        return {
            "rifiutato": True,
            "motivo_rifiuto": str(exc),
            "generazione": None,
            "piano_tecniche": None,
            "offuscamento": None,
        }

    candidate_techniques = {
        payload.id: applicable_techniques(payload, vuln_type)
        for payload in generation_result.payloads
    }

    if technique_hint:
        manual_names = [
            normalise_technique_name(part)
            for part in technique_hint.split(";")
            if part.strip()
        ]
        manual_names = list(dict.fromkeys(manual_names))
        technique_plan: dict[str, list[str]] = {}
        for payload in generation_result.payloads:
            available = candidate_techniques[payload.id]
            selected = [name for name in manual_names if name in available]
            excluded = [name for name in manual_names if name not in available]
            if excluded:
                logger.warning(
                    "Tecniche manuali non candidate per payload=%s: %s",
                    payload.id,
                    excluded,
                )
            technique_plan[payload.id] = selected
    else:
        technique_plan = build_technique_plan(
            generation_result.payloads,
            candidates_by_id=candidate_techniques,
            seed=technique_plan_seed,
            vuln_type=vuln_type,
        )

    logger.info("Tecniche candidate: %s", candidate_techniques)
    logger.info("Piano tecniche assegnato: %s", technique_plan)

    obf_config = obfuscator_config or ObfuscatorAgentConfig(model=MODELLO)
    obfuscator = ObfuscatorAgent(
        obf_config,
        prompt_builder=obfuscation_prompt_builder,
    )
    if generation_result.payloads:
        obfuscation_result = obfuscator.obfuscate_each(
            generation_result,
            technique_plan=technique_plan,
        )
    else:
        # Se nessun DBMS ha prodotto candidati, la pipeline non deve fermarsi:
        # il report finale deve comunque mostrare tutti i profili e i relativi errori.
        obfuscation_result = ObfuscationResult(
            vuln_type=vuln_type,
            items=[],
            skipped_payloads=[],
            failure_reasons={},
        )

    report_file = write_result_report(
        generation_result,
        obfuscation_result,
        technique_plan=technique_plan,
        candidate_techniques=candidate_techniques,
        output_path=report_path,
    )

    detected_coverage = sorted({
        technique
        for item in obfuscation_result.items
        for technique in item.techniques_detected
    })
    missing_ids = sorted(
        {payload.id for payload in generation_result.payloads}
        - {item.original_id for item in obfuscation_result.items}
    )

    return {
        "rifiutato": False,
        "generazione": generation_result,
        "tecniche_candidabili": candidate_techniques,
        "piano_tecniche": technique_plan,
        "offuscamento": obfuscation_result,
        "copertura_tecniche_rilevate": detected_coverage,
        "payload_saltati": missing_ids,
        "motivi_payload_saltati": obfuscation_result.failure_reasons,
        "file_txt": report_file,
        "dbms_errori_generazione": generation_result.dbms_errors,
    }


if __name__ == "__main__":
    log_format = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
    console_handler = logging.StreamHandler()
    console_handler.setFormatter(logging.Formatter(log_format))
    file_handler = logging.FileHandler("agente.log", mode="w", encoding="utf-8")
    file_handler.setFormatter(logging.Formatter(log_format))
    logging.basicConfig(level=logging.INFO, handlers=[console_handler, file_handler], force=True)

    vulnerability_type = input("Tipo di vulnerabilità (xss / sqli / cmd_injection): ").strip()
    selected_dbms = "all"
    if vulnerability_type.strip().lower() in {"sqli", "sql-injection", "sql_injection"}:
        filter_desc = input(
            "Descrivi il contesto applicativo e gli input da testare "
            f"(oppure inserisci una query SQL con un solo {SQL_INPUT_PLACEHOLDER} facoltativo): "
        ).strip() or None
        dbms_input = input(
            "DBMS da testare (all / mysql / postgresql / sqlite / sqlserver) [all]: "
        ).strip()
        selected_dbms = normalize_dbms(dbms_input or "all")
    else:
        filter_desc = input("Descrizione del filtro/contesto (vuoto se nessuno): ").strip() or None

    result = orchestra(
        vulnerability_type,
        filter_description=filter_desc,
        n=5,
        technique_plan_seed=None,
        report_path="output/risultato.txt",
        dbms=selected_dbms,
    )

    if result["rifiutato"]:
        print(f"\nGenerazione fallita: {result['motivo_rifiuto']}")
    else:
        generation = result["generazione"]
        obfuscation = result["offuscamento"]
        generated_label = "Codici SQL generati" if vulnerability_type.strip().lower() in {"sqli", "sql-injection", "sql_injection"} and any(getattr(p, "artifact_type", "") == "sql_statement" for p in generation.payloads) else "Payload generati"
        print(f"\n{generated_label}: {len(generation.payloads)}")
        if generation.dbms_errors:
            print("Profili DBMS non generati:")
            for profile, reason in generation.dbms_errors.items():
                print(f"  - {profile}: {reason}")
        print("Tecniche candidate:")
        for payload_id, techniques in result["tecniche_candidabili"].items():
            print(f"  - {payload_id}: {', '.join(techniques) if techniques else 'nessuna'}")
        print("Piano delle tecniche:")
        for payload_id, techniques in result["piano_tecniche"].items():
            print(f"  - {payload_id}: {', '.join(techniques) if techniques else 'nessuna'}")
        print(f"\nVarianti ottenute: {len(obfuscation.items)}")
        for item in obfuscation.items:
            status = "OK" if item.technique_plausibile is True else "PARZIALE / DA VERIFICARE"
            print(
                f"  - [{item.original_id}] DBMS={item.dbms} "
                f"richieste={item.techniques_requested} rilevate={item.techniques_detected} "
                f"fallite={item.techniques_failed} esito={status}"
            )
        print(f"Payload saltati: {result['payload_saltati']}")
        for payload_id, reason in result["motivi_payload_saltati"].items():
            print(f"  - {payload_id}: {reason}")
        print(f"Copertura tecniche rilevate: {result['copertura_tecniche_rilevate']}")
        print(f"\nReport aggiornato: {result['file_txt']}")
