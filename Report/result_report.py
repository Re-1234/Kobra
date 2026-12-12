"""Scrive il report finale Kobra, con sezioni distinte per DBMS nelle SQLi."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from Generatore.sql_validator import DBMS_PROFILES, SQLiValidator, normalize_dbms
from Offuscatore.Xss_obfuscation_lib import _decode_common_encodings, _cmd_decode, _cmd_norm
from Report.payload_quality import assess_xss_payload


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


def _write_cmd_assessment(lines: list[str], value: str, label: str) -> None:
    """Mostra la forma de-offuscata del frammento cmd injection.

    Il controllo e' euristico: de-offusca le tecniche shell (${IFS}, apici vuoti,
    backslash, base64) e mostra il comando che la shell eseguirebbe. Conferma che
    l'offuscamento preserva la semantica, senza eseguire nulla.
    """
    value = str(value or "")
    decoded = _cmd_norm(_cmd_decode(value))
    lines.append(f"Comando shell de-offuscato ({label}): {decoded or '<vuoto>'}")
    lines.append(
        "  NOTA: controllo statico e preliminare: non esegue comandi; de-offusca "
        "${IFS}, apici vuoti, backslash e base64 per mostrare il comando risultante."
    )


def _write_sqli_assessment(
    lines: list[str],
    validator: SQLiValidator,
    payload_id: str,
    value: str,
    dbms: str,
    context_hint: str,
    label: str,
    allow_comments: bool = False,
) -> None:
    # L'offuscamento SQLi puo' usare percent-encoding (es. %20): il DBMS riceve
    # l'input DOPO che il web server lo ha decodificato, quindi il controllo
    # statico va fatto sulla forma decodificata. Per un payload non codificato
    # la decodifica e' un no-op.
    # allow_comments: True solo per il payload TRASFORMATO, dove il commento
    # inline /**/ e' una tecnica di offuscamento legittima. Per l'ORIGINALE
    # resta False (un payload di base non deve contenere commenti).
    decoded = _decode_common_encodings(value)
    assessment = validator.validate_payload(
        payload_id=payload_id,
        value=decoded,
        dbms=dbms,
        context_hint=context_hint,
        allow_obfuscation_comments=allow_comments,
    )
    lines.append(f"Controllo statico {label}: {assessment.status}")
    if decoded != value:
        lines.append("  NOTA: controllo eseguito sulla forma decodificata (il server decodifica l'input prima del DB).")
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
    transformed_items = _get(obfuscation_result, "items", []) or [] if obfuscation_result is not None else []
    plan = technique_plan or {}
    candidates = candidate_techniques or {}
    dbms_errors = _get(generation_result, "dbms_errors", {}) or {}
    candidate_errors = _get(generation_result, "candidate_errors", {}) or {}
    context_analysis = _get(generation_result, "context_analysis", {}) or {}
    failure_reasons = _get(obfuscation_result, "failure_reasons", {}) or {} if obfuscation_result is not None else {}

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
        f"Payload generati: {len(generated_payloads)}",
        f"Varianti ottenute: {len(transformed_items)}",
        f"Payload senza variante: {len(skipped_ids)}",
        f"Candidati scartati dopo validazione/riparazione: {len(candidate_errors)}",
        "",
    ]

    if vuln_type.lower() == "xss":
        lines.extend([
            "NOTA: i controlli XSS sono statici e non dimostrano l'esecuzione nel browser.",
            "La verifica richiede il contesto reale della pagina (sink, escaping, CSP e filtri).",
            "",
        ])
    elif vuln_type.lower() in {"cmd_injection", "command-injection", "command_injection"}:
        lines.extend([
            "NOTA: i controlli command injection sono statici e preliminari. Non eseguono",
            "comandi e non dimostrano la vulnerabilità: dipende da come l'applicazione passa",
            "l'input alla shell. I frammenti vanno verificati esclusivamente in un laboratorio.",
            "Le varianti offuscate usano trasformazioni shell (${IFS} al posto dello spazio,",
            "apici vuoti, backslash, incapsulamento base64); il controllo sulla variante e'",
            "eseguito sulla forma de-offuscata, perche' la shell annulla queste trasformazioni",
            "prima di eseguire il comando.",
            "",
        ])
    elif vuln_type.lower() in {"sqli", "sql-injection", "sql_injection"}:
        requested_dbms = _display(_get(generation_result, "dbms", "all"), "all")
        lines.extend([
            f"Profili DBMS richiesti: {requested_dbms}",
            "NOTA: i controlli SQLi sono statici e preliminari. Non eseguono query e non",
            "dimostrano la vulnerabilità. La compatibilità effettiva dipende dalla query",
            "che incorpora l'input, dal driver, dal DBMS e dal contesto applicativo reale.",
            "I candidati generati sono frammenti da verificare esclusivamente in un laboratorio.",
            "Le varianti offuscate usano trasformazioni lessicali (case-mixing, commenti inline,",
            "whitespace alternativo, percent-encoding); il controllo sul payload trasformato e'",
            "eseguito sulla forma decodificata, perche' il server decodifica l'input prima del DB.",
            "",
        ])
        if context_analysis:
            lines.extend(["ANALISI STRUTTURATA DEL CONTESTO (euristica):"])
            lines.append(f"Tipo applicazione: {_display(context_analysis.get('application_type'))}")
            lines.append(f"Operazione: {_display(context_analysis.get('operation'))}")
            field_items = context_analysis.get("fields", []) or []
            field_text = ", ".join(
                f"{item.get('name')} ({item.get('data_type')})" for item in field_items
                if isinstance(item, dict)
            )
            lines.append(f"Campi riconosciuti: {field_text or 'nessuno identificato'}")
            lines.append(f"Contesto database: {_display(context_analysis.get('database_context'))}")
            lines.append(f"Struttura query: {_display(context_analysis.get('query_structure'))}")
            lines.append(f"Confidenza analisi: {_display(context_analysis.get('confidence'))}")
            for title, key in (("Fatti esplicitamente menzionati", "facts"), ("Ipotesi da non trattare come fatti", "assumptions"), ("Informazioni mancanti", "missing_information")):
                lines.append(title + ":")
                values = context_analysis.get(key, []) or []
                lines.extend(f"  - {value}" for value in values)
            lines.append("")

    if dbms_errors:
        lines.append("PROFILI DBMS NON GENERATI:")
        for profile in sorted(dbms_errors):
            lines.append(f"  [{str(profile).upper()}] {dbms_errors[profile]}")
        lines.append("")

    if vuln_type.lower() in {"sqli", "sql-injection", "sql_injection"}:
        validator = SQLiValidator()
        requested_dbms = normalize_dbms(_get(generation_result, "dbms", "all"))
        initial_profiles = list(DBMS_PROFILES) if requested_dbms == "all" else [requested_dbms]
        groups: dict[str, list[Any]] = {profile: [] for profile in initial_profiles}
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
            profile_candidate_errors = {
                key: value for key, value in candidate_errors.items()
                if str(key).startswith(profile + "_")
            }
            lines.extend([
                "-" * 78,
                f"DBMS: {profile.upper()}",
                f"Payload generati e validati: {len(profile_payloads)}",
                f"Varianti ottenute: {len(profile_items)}",
                f"Payload senza variante: {len(profile_skipped)}",
                f"Candidati esclusi dopo riparazione: {len(profile_candidate_errors)}",
                "",
            ])
            for failed_id, reason in sorted(profile_candidate_errors.items()):
                lines.append(f"CANDIDATO ESCLUSO [{failed_id}]: {reason}")
            if profile_candidate_errors:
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
                    "PAYLOAD GENERATO:",
                    raw or "<vuoto>",
                ])
                _write_sqli_assessment(
                    lines, validator, payload_id, raw, profile, context_hint, "originale"
                )

                if item is None:
                    reason = failure_reasons.get(payload_id, "il payload non compare tra gli output validati dell'Offuscatore.")
                    lines.extend([
                        "STATO OFFUSCAMENTO: NESSUNA VARIANTE OTTENUTA",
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
                    f"Origine trasformazione: {_get(item, 'transformation_source', 'llm')}",
                    "PAYLOAD TRASFORMATO:",
                    transformed or "<vuoto>",
                    f"Esito euristico tecniche: {'PARZIALE' if failed else 'COERENTE'}",
                ])
                if failure_reasons.get(payload_id):
                    lines.append(f"Dettagli passaggi non riusciti: {failure_reasons[payload_id]}")
                _write_sqli_assessment(
                    lines, validator, payload_id, transformed, profile, context_hint, "trasformato",
                    allow_comments=True,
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
            lines.append(
                f"{profile.upper()}: generati={len(ids)}, varianti={profile_variants}, "
                f"senza_variante={len(ids) - profile_variants}"
            )
        if dbms_errors:
            lines.append("Profili non generati: " + ", ".join(sorted(dbms_errors)))
        if candidate_errors:
            lines.append("Candidati esclusi dopo validazione/riparazione:")
            for failed_id, reason in sorted(candidate_errors.items()):
                lines.append(f"  - {failed_id}: {reason}")

    else:
        # Report storico per XSS e Command Injection.
        if candidate_errors:
            lines.extend([
                "-" * 78,
                "CANDIDATI SCARTATI DAL GENERATORE (prima dell'Offuscamento):",
            ])
            for failed_id, reason in sorted(candidate_errors.items()):
                lines.append(f"  [{failed_id}] NON GENERATO")
                lines.append(f"  Motivo: {reason}")
            lines.append("")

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
            elif vuln_type.lower() in {"cmd_injection", "command-injection", "command_injection"}:
                _write_cmd_assessment(lines, raw, "originale")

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
                f"Origine trasformazione: {_get(item, 'transformation_source', 'llm')}",
                "PAYLOAD TRASFORMATO:",
                transformed or "<vuoto>",
                f"Esito euristico tecniche: {'PARZIALE' if failed else 'COERENTE'}",
            ])
            if failure_reasons.get(payload_id):
                lines.append(f"Dettagli passaggi non riusciti: {failure_reasons[payload_id]}")
            if vuln_type.lower() == "xss":
                _write_xss_assessment(lines, transformed, "trasformato")
            elif vuln_type.lower() in {"cmd_injection", "command-injection", "command_injection"}:
                _write_cmd_assessment(lines, transformed, "trasformato")
            lines.append("")

    lines.extend([
        "",
        "=" * 78,
        "RIEPILOGO",
        "=" * 78,
        f"ID senza variante: {', '.join(skipped_ids) if skipped_ids else 'nessuno'}",
    ])

    all_detected = sorted({
        technique
        for item in transformed_items
        for technique in _as_list(_get(item, "techniques_detected", []))
    })
    lines.append(
        f"Copertura tecniche rilevate: {', '.join(all_detected) if all_detected else 'nessuna'}"
    )
    lines.append("")

    output.write_text("\n".join(lines), encoding="utf-8")
    return output