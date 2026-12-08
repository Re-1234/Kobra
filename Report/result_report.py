"""Scrive il report finale Kobra, con sezioni distinte per DBMS nelle SQLi."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from Generatore.sql_validator import DBMS_PROFILES, SQLiValidator, normalize_dbms
from Report.payload_quality import assess_xss_payload
from Generatore.Context_analyzer import analyze_application_context


def _get(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value] if value else []
    return [str(item) for item in value]


def _display(value: Any, fallback: str = "n/d") -> str:
    if value is None:
        return fallback
    text = str(value).strip()
    return text if text else fallback


def _assessment_lines(assessment: Any) -> list[str]:
    lines = [f"Controllo statico: {assessment.status}"]
    for issue in assessment.issues:
        lines.append(f"  ERRORE: {issue}")
    for note in assessment.notes:
        lines.append(f"  NOTA: {note}")
    return lines


def _write_xss_assessment(lines: list[str], value: str, label: str) -> None:
    assessment = assess_xss_payload(value)
    lines.append(f"Controllo statico {label}: {assessment.status}")
    for issue in assessment.issues:
        lines.append(f"  ERRORE: {issue}")
    for note in assessment.notes:
        lines.append(f"  NOTA: {note}")


def _write_sqli_assessment(
    lines: list[str],
    validator: SQLiValidator,
    payload_id: str,
    value: str,
    dbms: str,
    context_hint: str,
    label: str,
    query_template: str = "",
) -> None:
    assessment = validator.validate_payload(
        payload_id=payload_id,
        value=value,
        dbms=dbms,
        context_hint=context_hint,
        query_template=query_template,
    )
    lines.append(f"Controllo statico {label}: {assessment.status}")
    for issue in assessment.issues:
        lines.append(f"  ERRORE: {issue}")
    for note in assessment.notes:
        lines.append(f"  NOTA: {note}")


def write_result_report(
    generation_result: Any,
    obfuscation_result: Any,
    technique_plan: Optional[dict[str, list[str]]] = None,
    output_path: str | Path = "output/risultato.txt",
    candidate_techniques: Optional[dict[str, list[str]]] = None,
) -> Path:
    """Scrive generazione, validazione, offuscamento e riepilogo.

    Per SQLi il report è suddiviso per DBMS (MySQL, PostgreSQL, SQLite,
    SQL Server e, quando presente, unknown). Gli ID dei candidati vengono
    mantenuti nel formato dbms_pN per collegare generazione e offuscamento.
    """
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)

    vuln_type = str(_get(generation_result, "vuln_type", "n/d"))
    model = str(_get(generation_result, "model", "n/d"))
    generated_payloads = _get(generation_result, "payloads", []) or []
    sql_artifact_mode = (
        vuln_type.lower() in {"sqli", "sql-injection", "sql_injection"}
        and any(_get(item, "artifact_type", "input_value") in {"sql_statement", "sql_test_case"} for item in generated_payloads)
    )
    transformed_items = _get(obfuscation_result, "items", []) or [] if obfuscation_result is not None else []
    plan = technique_plan or {}
    candidates = candidate_techniques or {}
    dbms_errors = _get(generation_result, "dbms_errors", {}) or {}
    failure_reasons = _get(obfuscation_result, "failure_reasons", {}) or {} if obfuscation_result is not None else {}
    candidate_errors = _get(generation_result, "candidate_errors", {}) or {}

    transformed_by_id = {
        str(_get(item, "original_id", _get(item, "id", ""))): item
        for item in transformed_items
    }
    generated_by_id = {
        str(_get(payload, "id", "")): payload
        for payload in generated_payloads
    }
    generated_ids = set(generated_by_id)
    skipped_ids = sorted(generated_ids - set(transformed_by_id))

    lines: list[str] = [
        "=" * 78,
        "REPORT RISULTATO - GENERAZIONE E OFFUSCAMENTO",
        "=" * 78,
        f"Data esecuzione: {datetime.now().astimezone().isoformat(timespec='seconds')}",
        f"Tipo vulnerabilita': {vuln_type}",
        f"Modello generatore: {model}",
        f"Artefatti SQL generati: {len(generated_payloads)}" if sql_artifact_mode else f"Payload generati: {len(generated_payloads)}",
        f"Varianti ottenute: {len(transformed_items)}",
        (f"Template applicativi mantenuti: {sum(1 for item in generated_payloads if _get(item, 'artifact_type', '') == 'sql_statement')}" if sql_artifact_mode else f"Payload senza variante: {len(skipped_ids)}"),
        (f"Casi di test senza variante: {sum(1 for item in generated_payloads if _get(item, 'artifact_type', '') == 'sql_test_case' and str(_get(item, 'id', '')) not in transformed_by_id)}" if sql_artifact_mode else ""),
        f"Candidati scartati dopo validazione/riparazione: {len(candidate_errors)}",
        "",
    ]

    if vuln_type.lower() == "xss":
        lines.extend([
            "NOTA: i controlli XSS sono statici e non dimostrano l'esecuzione nel browser.",
            "La verifica richiede il contesto reale della pagina (sink, escaping, CSP e filtri).",
            "",
        ])
    elif vuln_type.lower() in {"sqli", "sql-injection", "sql_injection"}:
        requested_dbms = _display(_get(generation_result, "dbms", "all"), "all")
        supplied_context = str(_get(generation_result, "context", "") or "<non fornito>")
        has_query_template = supplied_context.count("__KOBRA_INPUT__") == 1
        lines.extend([
            f"Profili DBMS richiesti: {requested_dbms}",
            "Query SQL di laboratorio:" if has_query_template else "Descrizione del contesto applicativo:",
            supplied_context,
            "Modalità di validazione: query concreta (parser SQL)" if has_query_template else
            ("Modalità di generazione: template SQL e casi diagnostici parametrizzati" if sql_artifact_mode else
             "Modalità di validazione: descrittiva (analisi euristiche; query reale non fornita)"),
            "NOTA: i controlli sono statici e non eseguono query sul DBMS reale.",
            ("Gli artefatti sono query parametrizzate e casi diagnostici difensivi: non sono payload per aggirare l'autenticazione e non dimostrano la vulnerabilità." if sql_artifact_mode else
             "In modalità descrittiva non è possibile confermare il comportamento della query effettiva o la presenza di una vulnerabilità."),
            "",
        ])
        if not has_query_template:
            context_analysis = analyze_application_context(supplied_context)
            lines.extend([
                "ANALISI STRUTTURATA DEL CONTESTO (euristica):",
                context_analysis.to_prompt_text(),
                "",
                ("In modalità descrittiva vengono generati template applicativi e casi diagnostici SQL parametrizzati; non vengono generati input offensivi." if sql_artifact_mode else
                 "In modalità descrittiva i valori ordinari sono dati di test, non payload SQLi."),
                "I nomi di tabelle/colonne sono assunzioni esplicite e vanno adattati allo schema reale." if sql_artifact_mode else
                "La descrizione non consente di inferire query o schema reali.",
                "",
            ])

    if dbms_errors:
        lines.append("PROFILI DBMS NON GENERATI:")
        for profile in sorted(dbms_errors):
            lines.append(f"  [{str(profile).upper()}] {dbms_errors[profile]}")
        lines.append("")

    if vuln_type.lower() in {"sqli", "sql-injection", "sql_injection"}:
        validator = SQLiValidator()
        requested_dbms = normalize_dbms(_get(generation_result, "dbms", "all"))
        if requested_dbms == "all":
            profiles_to_show = list(DBMS_PROFILES)
        else:
            profiles_to_show = [requested_dbms]

        # Preinizializza i gruppi: un DBMS senza candidati deve comunque apparire.
        groups: dict[str, list[Any]] = {profile: [] for profile in profiles_to_show}
        for payload in generated_payloads:
            profile = normalize_dbms(_get(payload, "dbms", "unknown"))
            if profile == "all":
                profile = "unknown"
            groups.setdefault(profile, []).append(payload)

        order = [*DBMS_PROFILES, "unknown"]
        ordered_profiles = [name for name in order if name in groups]
        ordered_profiles.extend(sorted(set(groups) - set(ordered_profiles)))

        for profile in ordered_profiles:
            profile_payloads = groups[profile]
            profile_items = [
                transformed_by_id[str(_get(payload, "id", ""))]
                for payload in profile_payloads
                if str(_get(payload, "id", "")) in transformed_by_id
            ]
            profile_skipped = [
                str(_get(payload, "id", ""))
                for payload in profile_payloads
                if str(_get(payload, "id", "")) not in transformed_by_id
            ]
            lines.extend([
                "-" * 78,
                f"DBMS: {profile.upper()}",
                f"Artefatti SQL generati: {len(profile_payloads)}" if sql_artifact_mode else f"Payload generati: {len(profile_payloads)}",
                f"Varianti ottenute: {len(profile_items)}",
                (f"Template mantenuti: {sum(1 for item in profile_payloads if _get(item, 'artifact_type', '') == 'sql_statement')}" if sql_artifact_mode else f"Payload senza variante: {len(profile_skipped)}"),
                (f"Casi di test senza variante: {sum(1 for item in profile_payloads if _get(item, 'artifact_type', '') == 'sql_test_case' and str(_get(item, 'id', '')) not in transformed_by_id)}" if sql_artifact_mode else ""),
                f"Candidati scartati: {sum(1 for candidate_id in candidate_errors if candidate_id.startswith(profile + '_'))}",
            ])
            if profile in dbms_errors:
                lines.append(f"ERRORE PROFILO: {dbms_errors[profile]}")
            profile_candidate_errors = [
                (candidate_id, reason)
                for candidate_id, reason in sorted(candidate_errors.items())
                if candidate_id.startswith(profile + "_")
            ]
            for candidate_id, reason in profile_candidate_errors:
                lines.append(f"CANDIDATO SCARTATO [{candidate_id}]: {reason}")
            lines.append("")

            for index, payload in enumerate(profile_payloads, start=1):
                payload_id = str(_get(payload, "id", f"{profile}_p{index}"))
                raw = str(_get(payload, "raw", ""))
                context_hint = str(_get(payload, "context_hint", "") or "")
                item = transformed_by_id.get(payload_id)
                candidate_list = _as_list(candidates.get(payload_id))
                requested = _as_list(plan.get(payload_id))
                if not requested and item is not None:
                    requested = _as_list(_get(item, "techniques_requested", []))
                detected = _as_list(_get(item, "techniques_detected", [])) if item is not None else []
                failed = _as_list(_get(item, "techniques_failed", [])) if item is not None else []

                lines.extend([
                    "-" * 78,
                    f"[{payload_id}]",
                    f"DBMS di riferimento: {profile}",
                    f"Contesto dichiarato: {context_hint or 'non specificato'}",
                    f"Tecniche candidate: {', '.join(candidate_list) if candidate_list else 'n/d'}",
                    f"Tecniche pianificate: {', '.join(requested) if requested else 'n/d'}",
                    ("TEMPLATE SQL APPLICATIVO:" if _get(payload, "artifact_type", "input_value") == "sql_statement" else
                     "QUERY SQL DI TEST DI ROBUSTEZZA:" if _get(payload, "artifact_type", "input_value") == "sql_test_case" else
                     "INPUT DI TEST GENERATO:"),
                    raw or "<vuoto>",
                ])
                metadata = _get(payload, "metadata", {}) or {}
                if _get(payload, "artifact_type", "input_value") == "sql_test_case":
                    lines.extend([
                        f"Test: {_display(metadata.get('test_name'))}",
                        f"Scopo: {_display(metadata.get('purpose'))}",
                        f"Parametri bind: {metadata.get('parameters', {})}",
                        f"Comportamento atteso: {_display(metadata.get('expected_behavior'))}",
                    ])
                _write_sqli_assessment(
                    lines,
                    validator,
                    payload_id,
                    raw,
                    profile,
                    context_hint,
                    "originale",
                    query_template=str(_get(generation_result, "context", "") or ""),
                )

                if item is None:
                    is_sql_template = _get(payload, "artifact_type", "input_value") == "sql_statement"
                    reason = (
                        "La query parametrizzata applicativa viene mantenuta come codice SQL; l'offuscamento non è applicabile al template."
                        if is_sql_template else
                        failure_reasons.get(payload_id, "il payload non compare tra gli output validati dell'Offuscatore.")
                    )
                    lines.extend([
                        "STATO OFFUSCAMENTO: NON APPLICABILE (TEMPLATE SQL)" if is_sql_template else "STATO OFFUSCAMENTO: NESSUNA VARIANTE OTTENUTA",
                        f"Tecniche pianificate: {', '.join(requested) if requested else 'n/d'}",
                        f"Motivo: {reason}",
                        "",
                    ])
                    continue

                transformed = str(_get(item, "obfuscated", ""))
                if not failed:
                    failed = [name for name in requested if name not in detected]
                lines.extend([
                    f"Tecniche richieste: {', '.join(requested) if requested else 'n/d'}",
                    f"Tecniche rilevate: {', '.join(detected) if detected else 'nessuna'}",
                    f"Tecniche non rilevate: {', '.join(failed) if failed else 'nessuna'}",
                    "PAYLOAD TRASFORMATO:",
                    transformed or "<vuoto>",
                    f"Esito euristico tecniche: {'PARZIALE' if failed else 'COERENTE'}",
                ])
                _write_sqli_assessment(
                    lines,
                    validator,
                    payload_id,
                    transformed,
                    profile,
                    context_hint,
                    "trasformato",
                    query_template=str(_get(generation_result, "context", "") or ""),
                )
                lines.append("")

        lines.extend([
            "",
            "=" * 78,
            "RIEPILOGO SQLi PER DBMS",
            "=" * 78,
        ])
        for profile in ordered_profiles:
            ids = [str(_get(payload, "id", "")) for payload in groups[profile]]
            profile_variants = sum(1 for payload_id in ids if payload_id in transformed_by_id)
            if sql_artifact_mode:
                profile_items = groups[profile]
                template_count = sum(1 for payload in profile_items if _get(payload, "artifact_type", "") == "sql_statement")
                test_cases = [payload for payload in profile_items if _get(payload, "artifact_type", "") == "sql_test_case"]
                test_without_variant = sum(
                    1 for payload in test_cases
                    if str(_get(payload, "id", "")) not in transformed_by_id
                )
                lines.append(
                    f"{profile.upper()}: artefatti={len(ids)}, template={template_count}, "
                    f"casi_test={len(test_cases)}, varianti={profile_variants}, "
                    f"casi_test_senza_variante={test_without_variant}"
                )
            else:
                lines.append(
                    f"{profile.upper()}: generati={len(ids)}, varianti={profile_variants}, "
                    f"senza_variante={len(ids) - profile_variants}"
                )
        if dbms_errors:
            lines.append("Profili non generati: " + ", ".join(sorted(dbms_errors)))

    else:
        # Report storico per XSS e Command Injection.
        for index, payload in enumerate(generated_payloads, start=1):
            payload_id = str(_get(payload, "id", f"p{index}"))
            raw = str(_get(payload, "raw", ""))
            item = transformed_by_id.get(payload_id)
            candidate_list = _as_list(candidates.get(payload_id))
            requested = _as_list(plan.get(payload_id))
            if not requested and item is not None:
                requested = _as_list(_get(item, "techniques_requested", []))
            detected = _as_list(_get(item, "techniques_detected", [])) if item is not None else []
            failed = _as_list(_get(item, "techniques_failed", [])) if item is not None else []

            lines.extend([
                "-" * 78,
                f"[{payload_id}]",
                f"Tecniche candidate: {', '.join(candidate_list) if candidate_list else 'n/d'}",
                f"Tecniche pianificate: {', '.join(requested) if requested else 'n/d'}",
                "PAYLOAD GENERATO:",
                raw or "<vuoto>",
            ])
            if vuln_type.lower() == "xss":
                _write_xss_assessment(lines, raw, "originale")

            if item is None:
                reason = failure_reasons.get(payload_id, "il payload non compare tra gli output validati dell'Offuscatore.")
                lines.extend([
                    "STATO OFFUSCAMENTO: NESSUNA VARIANTE OTTENUTA",
                    f"Motivo: {reason}",
                    "",
                ])
                continue

            transformed = str(_get(item, "obfuscated", ""))
            if not failed:
                failed = [name for name in requested if name not in detected]
            lines.extend([
                f"Tecniche richieste: {', '.join(requested) if requested else 'n/d'}",
                f"Tecniche rilevate: {', '.join(detected) if detected else 'nessuna'}",
                f"Tecniche non rilevate: {', '.join(failed) if failed else 'nessuna'}",
                "PAYLOAD TRASFORMATO:",
                transformed or "<vuoto>",
                f"Esito euristico tecniche: {'PARZIALE' if failed else 'COERENTE'}",
            ])
            if vuln_type.lower() == "xss":
                _write_xss_assessment(lines, transformed, "trasformato")
            lines.append("")

    lines.extend([
        "",
        "=" * 78,
        "RIEPILOGO",
        "=" * 78,
        (f"ID casi di test SQL senza variante: {', '.join(str(_get(item, 'id', '')) for item in generated_payloads if _get(item, 'artifact_type', '') == 'sql_test_case' and str(_get(item, 'id', '')) not in transformed_by_id) or 'nessuno'}" if sql_artifact_mode else
         f"ID senza variante: {', '.join(skipped_ids) if skipped_ids else 'nessuno'}"),
    ])

    all_detected = sorted({
        technique
        for item in transformed_items
        for technique in _as_list(_get(item, "techniques_detected", []))
    })
    lines.append(
        f"Copertura tecniche rilevate: {', '.join(all_detected) if all_detected else 'nessuna'}"
    )
    if candidate_errors:
        lines.append("Candidati esclusi in generazione:")
        for candidate_id, reason in sorted(candidate_errors.items()):
            lines.append(f"  - {candidate_id}: {reason}")
    lines.append("")

    output.write_text("\n".join(lines), encoding="utf-8")
    return output
