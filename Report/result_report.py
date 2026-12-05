"""Esporta un report unico e leggibile in output/risultato.txt."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any, Optional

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


def write_result_report(
    generation_result: Any,
    obfuscation_result: Any,
    technique_plan: Optional[dict[str, list[str]]] = None,
    output_path: str | Path = "output/risultato.txt",
    candidate_techniques: Optional[dict[str, list[str]]] = None,
) -> Path:
    """Scrive input, output, tecniche, payload saltati e controlli statici.

    Il file ``output/risultato.txt`` viene sovrascritto a ogni esecuzione: in
    questo modo esiste sempre un unico file con l'ultimo risultato completo.
    """
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)

    vuln_type = str(_get(generation_result, "vuln_type", "n/d"))
    model = str(_get(generation_result, "model", "n/d"))
    generated_payloads = _get(generation_result, "payloads", []) or []
    transformed_items = _get(obfuscation_result, "items", []) or []
    plan = technique_plan or {}
    candidates = candidate_techniques or {}

    transformed_by_id = {
        str(_get(item, "original_id", _get(item, "id", ""))): item
        for item in transformed_items
    }
    generated_ids = {str(_get(payload, "id", "")) for payload in generated_payloads}
    skipped_ids = sorted(generated_ids - set(transformed_by_id))
    skipped_details_raw = _get(obfuscation_result, "skipped_payloads", []) or []
    skipped_details: dict[str, str] = {}
    for skipped in skipped_details_raw:
        skipped_id = str(_get(skipped, "original_id", _get(skipped, "id", "")))
        reason = str(_get(skipped, "reason", _get(skipped, "motivo", "")))
        if skipped_id:
            skipped_details[skipped_id] = reason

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
        "",
        "NOTA: i controlli XSS qui riportati sono statici. Non dimostrano che il payload",
        "venga eseguito: la verifica definitiva richiede il browser e il contesto reale",
        "della pagina di test (sink, escaping, CSP e filtri).",
        "",
    ]

    for index, payload in enumerate(generated_payloads, start=1):
        payload_id = str(_get(payload, "id", f"p{index}"))
        raw = str(_get(payload, "raw", ""))
        item = transformed_by_id.get(payload_id)
        candidate_list = _as_list(candidates.get(payload_id))
        requested = _as_list(plan.get(payload_id))
        if not requested and item is not None:
            requested = _as_list(_get(item, "techniques_requested", []))
        detected = _as_list(_get(item, "techniques_detected", [])) if item is not None else []
        failed = [name for name in requested if name not in detected]

        lines.extend([
            "-" * 78,
            f"[{payload_id}]",
            f"Tecniche candidate: {', '.join(candidate_list) if candidate_list else 'n/d'}",
            f"Tecniche pianificate: {', '.join(requested) if requested else 'n/d'}",
            "PAYLOAD GENERATO:",
            raw or "<vuoto>",
        ])

        if vuln_type.lower() == "xss":
            assessment = assess_xss_payload(raw)
            lines.append(f"Controllo statico originale: {assessment.status}")
            for problem in assessment.issues:
                lines.append(f"  ERRORE: {problem}")
            for note in assessment.notes:
                lines.append(f"  NOTA: {note}")

        if item is None:
            lines.extend([
                "STATO OFFUSCAMENTO: NESSUNA VARIANTE OTTENUTA",
                f"Tecniche pianificate: {', '.join(requested) if requested else 'n/d'}",
                f"Motivo: {skipped_details.get(payload_id) or 'il payload non compare tra gli output validati dell\'Offuscatore.'}",
            ])
            continue

        transformed = str(_get(item, "obfuscated", ""))
        stored_failed = _as_list(
            _get(item, "techniques_failed", _get(item, "failed_techniques", []))
        )
        if stored_failed:
            failed = stored_failed
        lines.extend([
            f"Tecniche richieste: {', '.join(requested) if requested else 'n/d'}",
            f"Tecniche rilevate: {', '.join(detected) if detected else 'nessuna'}",
            f"Tecniche non rilevate: {', '.join(failed) if failed else 'nessuna'}",
            "PAYLOAD TRASFORMATO:",
            transformed or "<vuoto>",
            f"Esito euristico tecniche: {'PARZIALE' if failed else 'COERENTE'}",
        ])

        if vuln_type.lower() == "xss":
            assessment = assess_xss_payload(transformed)
            lines.append(f"Controllo statico trasformato: {assessment.status}")
            for problem in assessment.issues:
                lines.append(f"  ERRORE: {problem}")
            for note in assessment.notes:
                lines.append(f"  NOTA: {note}")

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
    lines.append(f"Copertura tecniche rilevate: {', '.join(all_detected) if all_detected else 'nessuna'}")
    lines.append("")

    output.write_text("\n".join(lines), encoding="utf-8")
    return output
