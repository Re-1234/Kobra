"""Coordina generazione, validazione, pianificazione, offuscamento e report.

I payload XSS vengono offuscati con le tecniche reali (case-mixing,
attribute-usage, encoding, template-literal, concatenation) applicate al
markup/script effettivo del payload. In questa build l'offuscamento SQLi
resta disattivato (vedi ObfuscatorAgent.obfuscate): i candidati SQLi restano
disponibili per la generazione e i controlli statici, ma non ricevono varianti
testuali di elusione filtri.
"""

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
from Generatore.sql_validator import DBMS_PROFILES, normalize_dbms

try:
    from Generatore.context_analyzer import analyze_application_context
except ImportError:
    from Generatore.Context_analyzer import analyze_application_context

logger = logging.getLogger(__name__)
MODELLO = "llama3.2"

_TECHNIQUE_DESCRIPTIONS = {
    "case-mixing": (
        "alternanza del case su PIU' lettere (non una sola) di un nome di tag o attributo HTML "
        "gia' presente, es. onmousemove -> OnMoUsEmOvE; se nel payload sono presenti sia un tag "
        "sia un attributo, alternane il case su ENTRAMBI, non solo su uno; varia lo schema di "
        "alternanza da un payload all'altro invece di ripetere sempre lo stesso pattern; una "
        "sola lettera alternata e' un'evasione troppo debole contro un filtro case-insensitive "
        "anche semplice"
    ),
    "attribute-usage": "sostituzione del tag <script> con un tag non-script che usa un event handler HTML (onload, onerror, onclick, ecc.)",
    "encoding": (
        "codifica reversibile (entity HTML decimale/esadecimale, o escape unicode JavaScript "
        "solo per identificatori mai per numeri) applicata a un IDENTIFICATORE INTERO di almeno "
        "2 caratteri dentro il codice JavaScript o i valori testuali (es. l'intera parola "
        "'alert', non solo la prima lettera) e, se presente subito dopo, anche a un eventuale "
        "argomento numerico (es. 'alert(1)' -> anche l'1 va codificato); varia lo schema di "
        "codifica da un payload all'altro invece di usare sempre lo stesso; MAI ai delimitatori "
        "di tag e MAI agli apici (' \") o ai backtick (`), che devono restare letterali per "
        "permettere a concatenation/template-literal di trovare la stringa da trasformare"
    ),
    "template-literal": "uso di template literal (backtick) al posto di stringhe singole/doppie in un contesto JavaScript compatibile",
    "concatenation": "concatenazione di stringhe (operatore +) in un contesto JavaScript compatibile",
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
        "Devi trasformare il payload XSS applicando esclusivamente la tecnica assegnata, "
        "mantenendo il comportamento JavaScript dimostrativo del payload originale. "
        "Mantieni l'ID. Non aggiungere comportamenti diversi da quelli presenti. "
        "Restituisci esclusivamente JSON valido."
    )
    context_text = payload.context_hint or "non specificato"
    user = (
        f"ID: {payload.id}\n"
        f"Contesto dichiarato: {context_text}\n"
        f"Payload da trasformare: {json.dumps(payload.raw, ensure_ascii=False)}\n\n"
        f"Tecnica assegnata: {technique}.\n"
        f"Descrizione: {_TECHNIQUE_DESCRIPTIONS[technique]}.\n\n"
        "Applica solo questa tecnica, mantenendo il payload eseguibile e riconoscibile come XSS. "
        "Non rimuovere il trigger JavaScript dimostrativo. Non introdurre host esterni, "
        "esfiltrazione o comportamenti distruttivi. JavaScript e' case-sensitive: non alterare "
        "la capitalizzazione di identificatori o funzioni JavaScript durante case-mixing.\n\n"
        "REGOLE AGGIUNTIVE IMPORTANTI:\n"
        "- La trasformazione deve essere SOSTANZIALE, non il minimo indispensabile: per "
        "case-mixing alterna il case di PIU' lettere dell'identificativo (non una sola), e se nel "
        "payload compaiono sia un tag sia un attributo HTML alternane il case su ENTRAMBI; per "
        "encoding codifica un IDENTIFICATORE INTERO di almeno 2 caratteri (es. tutta la parola "
        "'alert'), non un solo carattere, e se subito dopo c'e' un argomento numerico (es. il "
        "'1' in alert(1)) codifica anche quello con un'entita' HTML. NON codificare MAI gli "
        "apici (' \") o i backtick (`): se erano caratteri letterali nell'originale devono "
        "restare letterali, perche' altre tecniche (concatenation, template-literal) li usano "
        "per individuare la stringa da trasformare.\n"
        "- NON ripetere sempre lo stesso identico schema di trasformazione: varia lo schema di "
        "alternanza del case e lo schema di encoding (entita' decimale, esadecimale o escape "
        "unicode JavaScript) da un payload all'altro.\n"
        "- Se l'attributo HTML del payload originale non ha le virgolette (es. onclick=alert(1)), "
        "puoi aggiungere apici dritti (\") attorno al valore se la trasformazione lo richiede, ma "
        "senza alterare il nome dell'attributo.\n"
        "- Usa SOLO apici dritti (' oppure \"): non usare mai apici tipografici (' ' \" \") o "
        "trattini speciali (— –) al posto di lettere, apici o parti del nome di un tag/attributo.\n\n"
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
    context_analysis = None
    generator_context = filter_description
    is_sqli = vuln_type.strip().lower() in {"sqli", "sql-injection", "sql_injection"}
    if is_sqli:
        if not (filter_description or "").strip():
            return {
                "rifiutato": True,
                "motivo_rifiuto": "Per SQLi descrivi il contesto applicativo e i campi di input da verificare.",
                "generazione": None,
                "piano_tecniche": None,
                "offuscamento": None,
            }
        context_analysis = analyze_application_context(filter_description)
        generator_context = (
            f"DESCRIZIONE FORNITA DALL'UTENTE:\n{filter_description.strip()}\n\n"
            "ANALISI STRUTTURATA DEL CONTEXT ANALYZER (fatti e ipotesi separati):\n"
            + context_analysis.to_prompt_text()
        )

    gen_config = generator_config or GeneratorAgentConfig(
        model=MODELLO,
        expected_payload_count=n,
    )
    generator_prompt_builder = partial(build_messages, n=n)
    generator = GeneratorAgent(gen_config, prompt_builder=generator_prompt_builder)

    try:
        if is_sqli:
            dbms = normalize_dbms(dbms)
        else:
            dbms = "unknown"
        generation_result: GenerationResult = generator.generate(
            vuln_type,
            generator_context,
            dbms=dbms,
        )
        # Il report conserva la descrizione originale, mentre il prompt ha ricevuto
        # anche la specifica strutturata prodotta dal ContextAnalyzer.
        generation_result.context = filter_description or ""
        if context_analysis is not None:
            generation_result.context_analysis = context_analysis.to_dict()
    except (RuntimeError, ValueError) as exc:
        logger.warning("Generazione fallita per vuln_type=%s: %s", vuln_type, exc)
        return {
            "rifiutato": True,
            "motivo_rifiuto": str(exc),
            "generazione": None,
            "piano_tecniche": None,
            "offuscamento": None,
        }

    # L'offuscamento SQLi resta disattivato (vedi ObfuscatorAgent.obfuscate):
    # i candidati restano nella generazione e nei controlli statici, ma senza
    # piano di tecniche. L'XSS invece riceve il piano reale.
    if is_sqli:
        candidate_techniques = {
            payload.id: [] for payload in generation_result.payloads
        }
    else:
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
        # Per SQLi il piano e' vuoto: obfuscate_each registra i candidati
        # come non trasformati, senza invocare il modello.
        obfuscation_result = obfuscator.obfuscate_each(
            generation_result,
            technique_plan=technique_plan,
        )
    else:
        obfuscation_result = ObfuscationResult(vuln_type=vuln_type)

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
    filter_desc = input("Descrivi il contesto applicativo e i campi di input da verificare: ").strip() or None

    selected_dbms = "all"
    if vulnerability_type.strip().lower() in {"sqli", "sql-injection", "sql_injection"}:
        dbms_input = input(
            "DBMS da testare (all / mysql / postgresql / sqlite / sqlserver / unknown) [all]: "
        ).strip()
        selected_dbms = normalize_dbms(dbms_input or "all")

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
        print(f"\nPayload generati: {len(generation.payloads)}")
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