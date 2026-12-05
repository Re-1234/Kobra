"""Esporta un report unico e leggibile in output/risultato.txt."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from payload_quality import assess_xss_payload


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
    candidate_techniques: Optional[dict[str, list[str]]] = None,
    output_path: str | Path = "output/risultato.txt",
) -> Path:
    """Scrive input, output, piano, verifiche e motivi dei payload saltati.

    Il percorso predefinito viene sovrascritto a ogni esecuzione per mantenere
    un unico file risultato aggiornato.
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
    failure_reasons = _get(obfuscation_result, "failure_reasons", {}) or {}

    lines = [
        "=" * 78,
        "REPORT RISULTATO - GENERAZIONE E OFFUSCAMENTO",
        "=" * 78,
        f"Data esecuzione: {datetime.now().astimezone().isoformat(timespec='seconds')}",
        f"Tipo vulnerabilità: {vuln_type}",
        f"Modello generatore: {model}",
        f"Payload generati: {len(generated_payloads)}",
        f"Varianti ottenute: {len(transformed_items)}",
        f"Payload senza variante: {len(skipped_ids)}",
        "",
        "NOTA: i controlli qui riportati sono statici/euristici. Non dimostrano che",
        "un payload venga eseguito né che superi un filtro. La verifica funzionale",
        "richiede un browser e un'applicazione di laboratorio autorizzata.",
        "",
    ]

    for index, payload in enumerate(generated_payloads, start=1):
        payload_id = str(_get(payload, "id", f"p{index}"))
        raw = str(_get(payload, "raw", ""))
        item = transformed_by_id.get(payload_id)
        requested = _as_list(plan.get(payload_id))
        candidate_names = _as_list(candidates.get(payload_id))
        if not requested and item is not None:
            requested = _as_list(_get(item, "techniques_requested", []))

        lines.extend([
            "-" * 78,
            f"[{payload_id}]",
            f"Tecniche candidate: {', '.join(candidate_names) if candidate_names else 'nessuna stimata'}",
            f"Tecniche pianificate: {', '.join(requested) if requested else 'nessuna'}",
            "PAYLOAD GENERATO:",
            raw or "<vuoto>",
        ])

        if vuln_type.lower() == "xss":
            assessment = assess_xss_payload(raw)
            lines.append(f"Controllo statico originale: {assessment.status}")
            lines.extend(f"  PROBLEMA: {entry}" for entry in assessment.issues)
            lines.extend(f"  NOTA: {entry}" for entry in assessment.notes)

        if item is None:
            reason = str(failure_reasons.get(payload_id, "Il payload non è presente tra gli output validati."))
            lines.extend([
                "STATO OFFUSCAMENTO: NESSUNA VARIANTE OTTENUTA",
                f"Motivo: {reason}",
            ])
            continue

        transformed = str(_get(item, "obfuscated", ""))
        detected = _as_list(_get(item, "techniques_detected", []))
        stored_failed = _as_list(_get(item, "techniques_failed", []))
        failed = stored_failed or [name for name in requested if name not in detected]
        lines.extend([
            f"Tecniche richieste: {', '.join(requested) if requested else 'n/d'}",
            f"Tecniche rilevate: {', '.join(detected) if detected else 'nessuna'}",
            f"Tecniche non rilevate: {', '.join(failed) if failed else 'nessuna'}",
            "PAYLOAD TRASFORMATO:",
            transformed or "<vuoto>",
            f"Esito euristico delle tecniche: {'PARZIALE' if failed else 'COERENTE'}",
        ])

        if vuln_type.lower() == "xss":
            assessment = assess_xss_payload(transformed)
            lines.append(f"Controllo statico trasformato: {assessment.status}")
            lines.extend(f"  PROBLEMA: {entry}" for entry in assessment.issues)
            lines.extend(f"  NOTA: {entry}" for entry in assessment.notes)

        if failure_reasons.get(payload_id):
            lines.append(f"Nota sui passaggi: {failure_reasons[payload_id]}")

    all_detected = sorted({
        name
        for item in transformed_items
        for name in _as_list(_get(item, "techniques_detected", []))
    })
    lines.extend([
        "",
        "=" * 78,
        "RIEPILOGO",
        "=" * 78,
        f"ID senza variante: {', '.join(skipped_ids) if skipped_ids else 'nessuno'}",
        f"Copertura tecniche rilevate: {', '.join(all_detected) if all_detected else 'nessuna'}",
        "",
    ])

    output.write_text("\n".join(lines), encoding="utf-8")
    return output
