"""XSS: validazione batch, riparazione mirata, backfill e cronologia (mixin).

Estratto da GeneratorAgent per contenere la lunghezza del file. E' un mixin che
GeneratorAgent eredita: i metodi restano `self.*` e usano gli helper condivisi
della classe principale (_find_duplicate_id, _find_near_duplicate_id,
_find_structural_duplicate_id, _attempt_seed, _call_ollama, _parse_output,
_select_replacement_by_id) e il validatore self.payload_validator.
"""

from __future__ import annotations

import json
import logging
import re
import time
from collections import Counter
from pathlib import Path
from typing import Optional

import requests

from Models import PayloadCandidate, GenerationResult
from Generatore.payload_validator import XSS_GENERATION_RULES
from Generatore.Xss_generation_lib import (
    _XSS_REPAIR_EXAMPLE_VARIANTS,
    _pick_repair_examples,
    _similarity,
    _structural_fingerprint,
    _xss_batch_diversity_issues,
    _xss_markup_integrity_issues,
    _xss_primary_tag_family,
)

logger = logging.getLogger(__name__)


class XssRepairMixin:
    """Validazione, riparazione, backfill e cronologia dei candidati XSS."""

    def _xss_history_tag_counts(self, history: list[dict[str, str]]) -> Counter[str]:
        recent = history[-self.config.xss_history_tag_window:]
        return Counter(
            family
            for record in recent
            if (family := _xss_primary_tag_family(record.get("raw", ""))) != "unknown"
        )

    def _append_xss_family_context(self, messages: list[dict]) -> list[dict]:
        """Aggiunge al prompt iniziale i vincoli di diversità per tag/famiglia."""
        history = self._load_xss_generation_history()
        counts = self._xss_history_tag_counts(history)
        overrepresented = sorted(
            (family, count)
            for family, count in counts.items()
            if count >= self.config.xss_history_tag_max_count
        )
        history_text = (
            ", ".join(f"<{family}> ({count} nelle ultime {self.config.xss_history_tag_window} registrazioni)"
                      for family, count in overrepresented)
            if overrepresented else "nessuna famiglia oltre la soglia"
        )
        instruction = (
            "VINCOLO DI DIVERSITA' STRUTTURALE XSS (OBBLIGATORIO):\n"
            f"- Nel batch usa al massimo {self.config.xss_max_same_tag_per_batch} candidato/i "
            "con lo stesso tag HTML primario.\n"
            "- Varia il tag primario: non produrre più candidati basati sul medesimo elemento "
            "cambiando soltanto evento, attributo, testo o valore.\n"
            f"- Famiglie sovra-rappresentate nella cronologia recente da evitare: {history_text}.\n"
            "- La diversità va ottenuta cambiando la famiglia strutturale, non soltanto il contenuto.\n"
            "- Se non riesci a rispettare questi vincoli, non riutilizzare una famiglia già presente: "
            "segnala il limite invece di duplicare il pattern."
        )
        updated = [dict(message) for message in messages]
        updated.append({"role": "user", "content": instruction})
        return updated

    def _find_batch_tag_family_duplicate(
        self,
        candidate: PayloadCandidate,
        candidates_by_id: dict[str, PayloadCandidate],
        accepted_ids: set[str],
        *,
        excluded_id: str,
    ) -> Optional[str]:
        family = _xss_primary_tag_family(candidate.raw)
        if family == "unknown":
            return None
        for other_id in accepted_ids:
            if other_id == excluded_id or other_id not in candidates_by_id:
                continue
            other_family = _xss_primary_tag_family(candidates_by_id[other_id].raw)
            if other_family == family:
                return other_id
        return None

    def _historical_tag_family_over_limit(
        self,
        candidate: PayloadCandidate,
        history: list[dict[str, str]],
    ) -> Optional[tuple[str, int]]:
        family = _xss_primary_tag_family(candidate.raw)
        if family == "unknown":
            return None
        count = self._xss_history_tag_counts(history).get(family, 0)
        if count >= self.config.xss_history_tag_max_count:
            return family, count
        return None

    # ------------------------------------------------------------------
    # Cronologia persistente XSS: evita ripetizioni anche tra esecuzioni.
    # Il file è un artefatto di output, non introduce un nuovo package/agente.
    # ------------------------------------------------------------------
    def _xss_history_path(self) -> Path:
        return Path(self.config.output_dir) / self.config.xss_history_filename

    def _history_records_from_raw(self, payloads: list[str], source: str) -> list[dict[str, str]]:
        records: list[dict[str, str]] = []
        for raw in payloads:
            value = str(raw or "").strip()
            if not value:
                continue
            records.append({
                "raw": value,
                "fingerprint": _structural_fingerprint(value),
                "source": source,
            })
        return records

    def _seed_xss_history_from_report(self) -> list[dict[str, str]]:
        report_name = self.config.xss_history_seed_report
        if not report_name:
            return []
        report_path = Path(report_name)
        if not report_path.is_file():
            return []
        try:
            report_text = report_path.read_text(encoding="utf-8")
        except OSError as exc:
            logger.warning("Impossibile leggere il report precedente %s: %s", report_path, exc)
            return []

        if not re.search(r"Tipo vulnerabilita'\s*:\s*xss\b", report_text, re.IGNORECASE):
            return []

        previous_payloads: list[str] = []
        pattern = re.compile(
            r"PAYLOAD GENERATO:\s*\n(.*?)(?=\nControllo statico originale:|\nSTATO OFFUSCAMENTO:|\Z)",
            re.IGNORECASE | re.DOTALL,
        )
        for match in pattern.finditer(report_text):
            value = match.group(1).strip()
            if value and not value.startswith("<vuoto>"):
                previous_payloads.append(value)

        records = self._history_records_from_raw(previous_payloads, f"report:{report_path}")
        if records:
            logger.info(
                "Cronologia XSS inizializzata dal report precedente: %d payload importati da %s",
                len(records), report_path,
            )
        return records

    def _load_xss_generation_history(self) -> list[dict[str, str]]:
        if not self.config.xss_history_enabled:
            return []
        history_path = self._xss_history_path()
        if not history_path.exists():
            seeded = self._seed_xss_history_from_report()
            if seeded:
                self._write_xss_generation_history(seeded)
            return seeded
        try:
            data = json.loads(history_path.read_text(encoding="utf-8"))
            raw_records = data.get("payloads", []) if isinstance(data, dict) else []
            records = [
                {
                    "raw": str(item.get("raw", "")).strip(),
                    "fingerprint": str(item.get("fingerprint", "")),
                    "source": str(item.get("source", "previous-run")),
                }
                for item in raw_records
                if isinstance(item, dict) and str(item.get("raw", "")).strip()
            ]
            return records[-self.config.xss_history_max_entries:]
        except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
            logger.warning("Cronologia XSS non leggibile (%s): la inizializzo nuovamente", exc)
            return self._seed_xss_history_from_report()

    def _write_xss_generation_history(self, records: list[dict[str, str]]) -> None:
        if not self.config.xss_history_enabled:
            return
        history_path = self._xss_history_path()
        history_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": 1,
            "payloads": records[-self.config.xss_history_max_entries:],
        }
        temporary_path = history_path.with_suffix(history_path.suffix + ".tmp")
        temporary_path.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        temporary_path.replace(history_path)

    def _remember_xss_generation(self, payloads: list[PayloadCandidate]) -> None:
        if not self.config.xss_history_enabled or not payloads:
            return
        records = self._load_xss_generation_history()
        known = {
            record.get("fingerprint") or _structural_fingerprint(record.get("raw", ""))
            for record in records
        }
        for candidate in payloads:
            raw = candidate.raw.strip()
            if not raw:
                continue
            fingerprint = _structural_fingerprint(raw)
            if fingerprint in known:
                continue
            records.append({
                "raw": raw,
                "fingerprint": fingerprint,
                "source": "generated",
            })
            known.add(fingerprint)
        self._write_xss_generation_history(records)

    def _find_historical_xss_duplicate(
        self,
        candidate: PayloadCandidate,
        history: list[dict[str, str]],
    ) -> Optional[str]:
        fingerprint = _structural_fingerprint(candidate.raw)
        for index, record in enumerate(reversed(history), start=1):
            old_raw = record.get("raw", "")
            old_fingerprint = record.get("fingerprint") or _structural_fingerprint(old_raw)
            if fingerprint and fingerprint == old_fingerprint:
                return f"una generazione precedente (voce storica {len(history) - index + 1})"
            if _similarity(candidate.raw, old_raw) >= self.config.diversity_similarity_threshold:
                return f"una generazione precedente (voce storica {len(history) - index + 1})"
        return None

    # ------------------------------------------------------------------
    # XSS: validazione batch + riparazione mirata dei soli respinti.
    # ------------------------------------------------------------------
    def _repair_rejected_xss_candidates(
        self,
        *,
        result: GenerationResult,
        base_messages: list[dict],
        filter_description: Optional[str],
    ) -> GenerationResult:
        """Conserva i candidati XSS validi e ripara soltanto quelli respinti."""
        candidates_by_id = {candidate.id: candidate for candidate in result.payloads}
        original_order = [candidate.id for candidate in result.payloads]

        validation = self.payload_validator.validate_batch(result)
        issues_by_id = {
            assessment.payload_id: list(assessment.issues)
            for assessment in validation.assessments
        }
        # Il validatore lessicale condiviso non basta a riconoscere ogni tag
        # troncato: controlliamo completezza dei tag e dei valori on*= prima
        # di pianificare tecniche o passare il candidato all'Offuscatore.
        for candidate in result.payloads:
            integrity_issues = _xss_markup_integrity_issues(candidate.raw)
            if integrity_issues:
                issues_by_id.setdefault(candidate.id, []).extend(integrity_issues)
        rejected_ids = [pid for pid in original_order if issues_by_id.get(pid)]

        # Near-duplicate anche nel batch iniziale: chi e' quasi-copia di un
        # altro candidato del batch viene trattato come respinto e rigenerato.
        self._add_batch_near_duplicates(
            candidates_by_id, original_order, issues_by_id, rejected_ids,
        )

        # Limite esplicito per tag primario: due <input> non diventano distinti
        # solo perché cambiano evento, attributi o valori.
        family_owners: dict[str, list[str]] = {}
        for payload_id in original_order:
            if payload_id in rejected_ids:
                continue
            family = _xss_primary_tag_family(candidates_by_id[payload_id].raw)
            if family == "unknown":
                continue
            owners = family_owners.setdefault(family, [])
            if len(owners) >= self.config.xss_max_same_tag_per_batch:
                issues_by_id.setdefault(payload_id, []).append(
                    f"Tag/famiglia primaria <{family}> già presente in {', '.join(owners)} "
                    f"nel batch; il limite è {self.config.xss_max_same_tag_per_batch} candidato/i. "
                    "Rigenera usando un tag primario differente."
                )
                rejected_ids.append(payload_id)
            else:
                owners.append(payload_id)

        history = self._load_xss_generation_history()
        historical_payloads = [record.get("raw", "") for record in history]
        for payload_id in original_order:
            candidate = candidates_by_id[payload_id]
            historical_match = self._find_historical_xss_duplicate(candidate, history)
            if historical_match and payload_id not in rejected_ids:
                issues_by_id.setdefault(payload_id, []).append(
                    f"Payload già generato in {historical_match}; non riproporlo. "
                    "Genera una famiglia strutturalmente diversa rispetto alla cronologia."
                )
                rejected_ids.append(payload_id)
            family_limit = self._historical_tag_family_over_limit(candidate, history)
            if family_limit and payload_id not in rejected_ids:
                family, count = family_limit
                issues_by_id.setdefault(payload_id, []).append(
                    f"La famiglia HTML <{family}> è troppo ricorrente nella cronologia "
                    f"({count} occorrenze nelle ultime {self.config.xss_history_tag_window} registrazioni); "
                    "scegli un tag primario diverso."
                )
                rejected_ids.append(payload_id)

        candidate_errors = dict(getattr(result, "candidate_errors", {}) or {})

        if not rejected_ids:
            logger.info("Validazione preliminare XSS superata per tutti i candidati")
            self._remember_xss_generation(result.payloads)
            return result

        repair_raw_outputs: list[str] = [result.raw_model_output] if result.raw_model_output else []
        accepted_ids = set(original_order) - set(rejected_ids)

        for payload_id in rejected_ids:
            current_candidate = candidates_by_id[payload_id]
            current_issues = list(issues_by_id[payload_id])
            repaired = False

            # Avoid list: il candidato respinto + gli altri fratelli del batch.
            avoid_payloads: list[str] = [current_candidate.raw] + [
                c.raw for pid, c in candidates_by_id.items() if pid != payload_id
            ]
            avoid_payloads.extend(
                value for value in historical_payloads[-self.config.xss_history_prompt_limit:]
                if value
            )
            avoid_families = {
                _xss_primary_tag_family(candidates_by_id[other_id].raw)
                for other_id in accepted_ids
                if other_id in candidates_by_id and other_id != payload_id
            }
            current_family = _xss_primary_tag_family(current_candidate.raw)
            if current_family != "unknown":
                avoid_families.add(current_family)
            historical_family_counts = self._xss_history_tag_counts(history)
            avoid_families.update(
                family for family, count in historical_family_counts.items()
                if count >= self.config.xss_history_tag_max_count
            )

            logger.warning(
                "Candidato XSS respinto: id=%s; avvio riparazione mirata (%d tentativi massimi). Problemi: %s",
                payload_id, self.config.max_candidate_repair_attempts, " | ".join(current_issues),
            )

            for repair_attempt in range(1, self.config.max_candidate_repair_attempts + 1):
                repair_messages = self._build_candidate_repair_messages(
                    candidate=current_candidate,
                    issues=current_issues,
                    filter_description=filter_description,
                    repair_attempt=repair_attempt,
                    avoid_payloads=avoid_payloads,
                    avoid_families=sorted(avoid_families),
                )
                repair_seed = self._attempt_seed(f"{payload_id}::xss", repair_attempt)
                try:
                    raw_repair = self._call_ollama(repair_messages, seed=repair_seed)
                    repair_raw_outputs.append(raw_repair)
                    replacement_result = self._parse_output(
                        raw_repair, result.vuln_type, filter_description,
                    )
                    replacement = self._select_replacement_by_id(
                        replacement_result.payloads, payload_id
                    )
                    if not replacement.technique_hint:
                        replacement.technique_hint = current_candidate.technique_hint

                    assessment = self.payload_validator.validate_payload(
                        payload_id, replacement.raw, result.vuln_type,
                    )
                    integrity_issues = _xss_markup_integrity_issues(replacement.raw)
                    if integrity_issues:
                        assessment.accepted = False
                        assessment.issues.extend(integrity_issues)
                    duplicate_of = self._find_duplicate_id(
                        replacement, candidates_by_id, excluded_id=payload_id
                    )
                    structural_duplicate_of = self._find_structural_duplicate_id(
                        replacement, candidates_by_id, excluded_id=payload_id
                    )
                    near_duplicate_of = self._find_near_duplicate_id(
                        replacement, candidates_by_id, excluded_id=payload_id
                    )
                    historical_duplicate = self._find_historical_xss_duplicate(
                        replacement, history
                    )
                    family_duplicate_of = self._find_batch_tag_family_duplicate(
                        replacement, candidates_by_id, accepted_ids, excluded_id=payload_id
                    )
                    historical_family_limit = self._historical_tag_family_over_limit(
                        replacement, history
                    )
                    if duplicate_of:
                        assessment.accepted = False
                        assessment.issues.append(
                            f"Il payload e' gia' stato generato per {duplicate_of}: non riproporlo. "
                            "Genera una struttura realmente diversa mantenendo lo stesso ID."
                        )
                    elif structural_duplicate_of:
                        assessment.accepted = False
                        assessment.issues.append(
                            f"La stessa famiglia strutturale e' gia' stata generata per {structural_duplicate_of}; "
                            "non cambiare soltanto numeri, stringhe o testo, ma proponi una famiglia diversa."
                        )
                    elif near_duplicate_of:
                        assessment.accepted = False
                        assessment.issues.append(
                            f"Il payload e' troppo simile a {near_duplicate_of}; genera una struttura distinta."
                        )
                    elif historical_duplicate:
                        assessment.accepted = False
                        assessment.issues.append(
                            f"Questo payload/famiglia è già comparso in {historical_duplicate}. "
                            "Non basta cambiare il numero, la stringa o il testo: genera una struttura diversa."
                        )
                    elif family_duplicate_of:
                        replacement_family = _xss_primary_tag_family(replacement.raw)
                        assessment.accepted = False
                        assessment.issues.append(
                            f"Il tag primario <{replacement_family}> è già usato da {family_duplicate_of} "
                            "nel batch corrente; scegli una famiglia HTML non ancora usata."
                        )
                    elif historical_family_limit:
                        family, count = historical_family_limit
                        assessment.accepted = False
                        assessment.issues.append(
                            f"Il tag primario <{family}> è sovra-rappresentato nella cronologia "
                            f"({count} nelle ultime {self.config.xss_history_tag_window} registrazioni); "
                            "scegli una famiglia differente."
                        )

                    if assessment.accepted:
                        candidates_by_id[payload_id] = replacement
                        accepted_ids.add(payload_id)
                        repaired = True
                        logger.info(
                            "Candidato XSS corretto: id=%s al tentativo %d/%d",
                            payload_id, repair_attempt, self.config.max_candidate_repair_attempts,
                        )
                        break

                    if replacement.raw.strip() not in {p.strip() for p in avoid_payloads}:
                        avoid_payloads.append(replacement.raw)
                    replacement_family = _xss_primary_tag_family(replacement.raw)
                    if replacement_family != "unknown":
                        avoid_families.add(replacement_family)
                    current_candidate = replacement
                    current_issues = list(assessment.issues)
                    logger.warning(
                        "Riparazione XSS non superata: id=%s, tentativo=%d/%d, problemi=%s",
                        payload_id, repair_attempt, self.config.max_candidate_repair_attempts,
                        " | ".join(current_issues),
                    )
                except (ValueError, json.JSONDecodeError) as exc:
                    current_issues = [str(exc)]
                    logger.warning("Risposta di riparazione XSS non valida per %s: %s", payload_id, exc)
                except requests.RequestException as exc:
                    current_issues = [f"Errore temporaneo Ollama: {exc}"]
                    logger.warning("Errore Ollama durante la riparazione XSS per %s: %s", payload_id, exc)

                if repair_attempt < self.config.max_candidate_repair_attempts:
                    time.sleep(self.config.retry_backoff_seconds * repair_attempt)

            if not repaired:
                details = " | ".join(current_issues) or "problema non specificato"
                candidate_errors[payload_id] = (
                    f"Riparazione fallita dopo {self.config.max_candidate_repair_attempts} tentativi: {details}"
                )
                candidates_by_id.pop(payload_id, None)

        # Se dopo le riparazioni il batch e' rimasto sotto il conteggio atteso
        # (candidati scartati definitivamente, vedi candidate_errors sopra),
        # generiamo candidati sostitutivi con ID NUOVI per completare il
        # batch, invece di restituire silenziosamente meno payload del
        # richiesto. Il motivo dello scarto originale resta comunque
        # leggibile in candidate_errors con l'ID originale.
        expected_count = self.config.expected_payload_count
        if expected_count is not None:
            missing = expected_count - len(candidates_by_id)
            if missing > 0:
                logger.warning(
                    "Batch XSS incompleto dopo le riparazioni (%d/%d): avvio backfill per %d slot mancanti.",
                    len(candidates_by_id), expected_count, missing,
                )
                self._backfill_missing_xss_candidates(
                    candidates_by_id=candidates_by_id,
                    original_order=original_order,
                    missing=missing,
                    filter_description=filter_description,
                    history=history,
                    repair_raw_outputs=repair_raw_outputs,
                    candidate_errors=candidate_errors,
                )

        # Il controllo di diversita' sul batch INIZIALE non basta: un
        # candidato con <script>/stringa generato all'inizio puo' comunque
        # essere scartato durante le riparazioni o il backfill (duplicato,
        # markup incompleto), lasciando un batch FINALE di nuovo omogeneo
        # (solo event-handler con argomenti numerici). Qui ricontrolliamo il
        # batch davvero rimasto e, se serve, forziamo la sostituzione di un
        # candidato per recuperare la diversita' strutturale.
        if _xss_batch_diversity_issues(list(candidates_by_id.values())):
            self._enforce_xss_structural_diversity(
                candidates_by_id=candidates_by_id,
                original_order=original_order,
                filter_description=filter_description,
                history=history,
                repair_raw_outputs=repair_raw_outputs,
            )

        retained = [candidates_by_id[pid] for pid in original_order if pid in candidates_by_id]
        repaired_result = GenerationResult(
            vuln_type=result.vuln_type,
            context=result.context,
            payloads=retained,
            model=result.model,
            temperature=result.temperature,
            raw_model_output="\n\n--- RIPARAZIONI XSS MIRATE ---\n\n".join(
                output for output in repair_raw_outputs if output
            ),
            candidate_errors=candidate_errors,
        )

        self._remember_xss_generation(repaired_result.payloads)
        logger.info(
            "Validazione XSS completata: %d candidati mantenuti, %d candidati riparati",
            len(repaired_result.payloads), len(rejected_ids),
        )
        return repaired_result

    def _enforce_xss_structural_diversity(
        self,
        *,
        candidates_by_id: dict[str, PayloadCandidate],
        original_order: list[str],
        filter_description: Optional[str],
        history: list[dict[str, str]],
        repair_raw_outputs: list[str],
    ) -> None:
        """Se il batch FINALE manca ancora di <script>/stringa JS, sostituisce
        un candidato esistente con un payload che soddisfi entrambi insieme
        (es. <script>alert('KOBRA-XSS')</script>), invece di lasciare il
        batch strutturalmente omogeneo (solo event-handler, soli argomenti
        numerici) come accaduto quando il candidato diversificato iniziale
        viene scartato durante riparazioni/backfill per altri motivi.
        """
        if not candidates_by_id:
            return
        target_id = next(
            (pid for pid in reversed(original_order) if pid in candidates_by_id),
            None,
        )
        if target_id is None:
            return

        target_candidate = candidates_by_id[target_id]
        historical_payloads = [record.get("raw", "") for record in history]
        avoid_payloads = [c.raw for pid, c in candidates_by_id.items() if pid != target_id]
        avoid_payloads.extend(
            value for value in historical_payloads[-self.config.xss_history_prompt_limit:]
            if value
        )
        avoid_families = {
            _xss_primary_tag_family(c.raw)
            for pid, c in candidates_by_id.items() if pid != target_id
        }
        avoid_families.discard("unknown")

        issues = [
            "Il batch attuale non contiene ne' un elemento <script> inline ne' "
            "un argomento JavaScript tra apici: nessun candidato soddisfa "
            "questi due requisiti di diversita'. Sostituisci QUESTO candidato "
            "con un payload che usi <script> contenente un argomento testuale "
            "tra apici, ad esempio nello stile di <script>alert('KOBRA-XSS')</script>, "
            "adattato al contesto dichiarato: cosi' soddisfi entrambi i requisiti insieme."
        ]

        for attempt in range(1, self.config.max_candidate_repair_attempts + 1):
            repair_messages = self._build_candidate_repair_messages(
                candidate=target_candidate,
                issues=issues,
                filter_description=filter_description,
                repair_attempt=attempt,
                avoid_payloads=avoid_payloads,
                avoid_families=sorted(avoid_families),
            )
            seed: Optional[int] = None
            if self.config.vary_seed_per_attempt:
                seed = abs(hash(f"{target_id}::xss-diversity::{attempt}")) & 0x7FFFFFFF
            try:
                raw_out = self._call_ollama(repair_messages, seed=seed)
                repair_raw_outputs.append(raw_out)
                replacement_result = self._parse_output(raw_out, "xss", filter_description)
                replacement = self._select_replacement_by_id(replacement_result.payloads, target_id)

                assessment = self.payload_validator.validate_payload(
                    target_id, replacement.raw, "xss",
                )
                integrity_issues = _xss_markup_integrity_issues(replacement.raw)
                if integrity_issues:
                    assessment.accepted = False
                    assessment.issues.extend(integrity_issues)
                if self._find_duplicate_id(replacement, candidates_by_id, excluded_id=target_id):
                    assessment.accepted = False
                # NOTA: qui NON si applica il controllo storico anti-duplicati.
                # Lo scopo di questo slot e' garantire la copertura delle tecniche
                # di offuscamento che richiedono uno <script> inline e una stringa
                # JS (attribute-usage, template-literal, concatenation). La forma
                # canonica che le soddisfa tutte insieme (<script>alert('...')>) e'
                # per natura "comune" e quasi sempre gia' presente in cronologia:
                # applicare qui la deduplica storica bloccherebbe sistematicamente
                # l'unico payload che sblocca quelle tecniche. La novita' tra run
                # resta garantita dagli ALTRI candidati, che restano soggetti alla
                # cronologia; solo questo slot di copertura ne e' esente.

                candidate_pool = [
                    c for pid, c in candidates_by_id.items() if pid != target_id
                ] + [replacement]
                if assessment.accepted and not _xss_batch_diversity_issues(candidate_pool):
                    candidates_by_id[target_id] = replacement
                    logger.info(
                        "Diversita' strutturale XSS forzata con successo: id=%s sostituito "
                        "al tentativo %d/%d.",
                        target_id, attempt, self.config.max_candidate_repair_attempts,
                    )
                    return

                target_candidate = replacement
            except (ValueError, json.JSONDecodeError) as exc:
                logger.warning(
                    "Forzatura diversita' XSS: risposta non valida per %s, tentativo %d: %s",
                    target_id, attempt, exc,
                )
            except requests.RequestException as exc:
                logger.warning(
                    "Forzatura diversita' XSS: errore Ollama per %s, tentativo %d: %s",
                    target_id, attempt, exc,
                )

            if attempt < self.config.max_candidate_repair_attempts:
                time.sleep(self.config.retry_backoff_seconds * attempt)

        logger.warning(
            "Impossibile forzare la diversita' strutturale XSS (script/stringa) dopo %d tentativi; "
            "il batch restera' privo di attribute-usage/template-literal/concatenation per questa esecuzione.",
            self.config.max_candidate_repair_attempts,
        )

    def _backfill_missing_xss_candidates(
        self,
        *,
        candidates_by_id: dict[str, PayloadCandidate],
        original_order: list[str],
        missing: int,
        filter_description: Optional[str],
        history: list[dict[str, str]],
        repair_raw_outputs: list[str],
        candidate_errors: dict[str, str],
    ) -> None:
        """Genera candidati sostitutivi con ID nuovi per completare il batch XSS.

        Usato quando uno o piu' candidati sono stati scartati definitivamente
        (vedi candidate_errors) e il batch risulterebbe altrimenti incompleto
        rispetto a expected_payload_count. Riusa la stessa macchina di
        riparazione/validazione di _repair_rejected_xss_candidates, ma con un
        ID nuovo invece di correggere un candidato esistente, cosi' il motivo
        dello scarto originale resta leggibile nel report con l'ID originale.
        """
        existing_numbers = [
            int(match.group(1))
            for pid in original_order
            if (match := re.search(r"(\d+)$", pid))
        ]
        next_number = max(existing_numbers, default=len(original_order)) + 1

        historical_payloads = [record.get("raw", "") for record in history]
        historical_family_counts = self._xss_history_tag_counts(history)

        for _ in range(missing):
            new_id = f"p{next_number}"
            while new_id in candidates_by_id or new_id in original_order:
                next_number += 1
                new_id = f"p{next_number}"
            next_number += 1

            avoid_payloads = [c.raw for c in candidates_by_id.values()]
            avoid_payloads.extend(
                value for value in historical_payloads[-self.config.xss_history_prompt_limit:]
                if value
            )
            avoid_families = {
                _xss_primary_tag_family(c.raw) for c in candidates_by_id.values()
            }
            avoid_families.discard("unknown")
            avoid_families.update(
                family for family, count in historical_family_counts.items()
                if count >= self.config.xss_history_tag_max_count
            )

            placeholder = PayloadCandidate(id=new_id, raw="", technique_hint="")
            current_issues = [
                "SLOT VUOTO: un candidato precedente di questo batch e' stato scartato "
                "definitivamente dopo le riparazioni. Genera un payload XSS completamente "
                "nuovo (non e' una riparazione: non esiste un candidato precedente da correggere) "
                "per completare il batch al conteggio richiesto."
            ]
            accepted = False
            last_detail = "nessun tentativo valido"

            for backfill_attempt in range(1, self.config.max_candidate_repair_attempts + 1):
                repair_messages = self._build_candidate_repair_messages(
                    candidate=placeholder,
                    issues=current_issues,
                    filter_description=filter_description,
                    repair_attempt=backfill_attempt,
                    avoid_payloads=avoid_payloads,
                    avoid_families=sorted(avoid_families),
                )
                backfill_seed: Optional[int] = None
                if self.config.vary_seed_per_attempt:
                    backfill_seed = abs(hash(
                        f"{new_id}::xss-backfill::{backfill_attempt}"
                    )) & 0x7FFFFFFF
                try:
                    raw_backfill = self._call_ollama(repair_messages, seed=backfill_seed)
                    repair_raw_outputs.append(raw_backfill)
                    backfill_result = self._parse_output(raw_backfill, "xss", filter_description)
                    if not backfill_result.payloads:
                        raise ValueError("Nessun candidato restituito per il backfill")
                    candidate = backfill_result.payloads[0]
                    candidate.id = new_id

                    assessment = self.payload_validator.validate_payload(
                        new_id, candidate.raw, "xss",
                    )
                    integrity_issues = _xss_markup_integrity_issues(candidate.raw)
                    if integrity_issues:
                        assessment.accepted = False
                        assessment.issues.extend(integrity_issues)
                    duplicate_of = self._find_duplicate_id(
                        candidate, candidates_by_id, excluded_id=new_id
                    )
                    structural_duplicate_of = self._find_structural_duplicate_id(
                        candidate, candidates_by_id, excluded_id=new_id
                    )
                    near_duplicate_of = self._find_near_duplicate_id(
                        candidate, candidates_by_id, excluded_id=new_id
                    )
                    historical_duplicate = self._find_historical_xss_duplicate(candidate, history)
                    family_duplicate_of = self._find_batch_tag_family_duplicate(
                        candidate, candidates_by_id, set(candidates_by_id.keys()), excluded_id=new_id
                    )
                    historical_family_limit = self._historical_tag_family_over_limit(candidate, history)

                    if duplicate_of:
                        assessment.accepted = False
                        assessment.issues.append(
                            f"Il payload e' gia' stato generato per {duplicate_of}: non riproporlo."
                        )
                    elif structural_duplicate_of:
                        assessment.accepted = False
                        assessment.issues.append(
                            f"La stessa famiglia strutturale e' gia' stata generata per {structural_duplicate_of}."
                        )
                    elif near_duplicate_of:
                        assessment.accepted = False
                        assessment.issues.append(
                            f"Il payload e' troppo simile a {near_duplicate_of}."
                        )
                    elif historical_duplicate:
                        assessment.accepted = False
                        assessment.issues.append(
                            f"Questo payload/famiglia e' gia' comparso in {historical_duplicate}."
                        )
                    elif family_duplicate_of:
                        replacement_family = _xss_primary_tag_family(candidate.raw)
                        assessment.accepted = False
                        assessment.issues.append(
                            f"Il tag primario <{replacement_family}> e' gia' usato da {family_duplicate_of} nel batch."
                        )
                    elif historical_family_limit:
                        family, count = historical_family_limit
                        assessment.accepted = False
                        assessment.issues.append(
                            f"Il tag primario <{family}> e' sovra-rappresentato nella cronologia "
                            f"({count} nelle ultime {self.config.xss_history_tag_window} registrazioni)."
                        )

                    if assessment.accepted:
                        candidates_by_id[new_id] = candidate
                        original_order.append(new_id)
                        accepted = True
                        logger.info(
                            "Backfill XSS riuscito: nuovo id=%s al tentativo %d/%d (slot mancante colmato).",
                            new_id, backfill_attempt, self.config.max_candidate_repair_attempts,
                        )
                        break

                    if candidate.raw.strip() not in {p.strip() for p in avoid_payloads}:
                        avoid_payloads.append(candidate.raw)
                    candidate_family = _xss_primary_tag_family(candidate.raw)
                    if candidate_family != "unknown":
                        avoid_families.add(candidate_family)
                    placeholder = candidate
                    current_issues = list(assessment.issues)
                    last_detail = " | ".join(current_issues) or "problema non specificato"
                    logger.warning(
                        "Backfill XSS non superato: id=%s, tentativo=%d/%d, problemi=%s",
                        new_id, backfill_attempt, self.config.max_candidate_repair_attempts, last_detail,
                    )
                except (ValueError, json.JSONDecodeError) as exc:
                    current_issues = [str(exc)]
                    last_detail = str(exc)
                    logger.warning("Backfill XSS: risposta non valida per %s: %s", new_id, exc)
                except requests.RequestException as exc:
                    current_issues = [f"Errore temporaneo Ollama: {exc}"]
                    last_detail = str(exc)
                    logger.warning("Backfill XSS: errore Ollama per %s: %s", new_id, exc)

                if backfill_attempt < self.config.max_candidate_repair_attempts:
                    time.sleep(self.config.retry_backoff_seconds * backfill_attempt)

            if not accepted:
                candidate_errors[new_id] = (
                    f"Backfill fallito dopo {self.config.max_candidate_repair_attempts} tentativi: {last_detail}"
                )
                logger.error(
                    "Backfill XSS non riuscito per lo slot %s: il batch restera' incompleto per questo slot.",
                    new_id,
                )

    def _build_candidate_repair_messages(
        self,
        *,
        candidate: PayloadCandidate,
        issues: list[str],
        filter_description: Optional[str],
        repair_attempt: int,
        avoid_payloads: Optional[list[str]] = None,
        avoid_families: Optional[list[str]] = None,
    ) -> list[dict]:
        system_prompt = (
            "Sei un assistente che supporta test di sicurezza in un laboratorio "
            "locale autorizzato. Non eseguire query ne' inviare richieste a sistemi."
        )
        issue_text = "\n".join(f"- {issue}" for issue in issues) or "- candidato non plausibile"

        examples = _pick_repair_examples(
            _XSS_REPAIR_EXAMPLE_VARIANTS, candidate.id, repair_attempt
        )

        avoid_block = ""
        if avoid_payloads:
            unique = list(dict.fromkeys(
                p.strip() for p in avoid_payloads if p and p.strip()
            ))
            if unique:
                avoid_block = (
                    "PAYLOAD GIA' GENERATI IN QUESTA O IN ESECUZIONI PRECEDENTI, "
                    "OPPURE GIA' SCARTATI — NON riproporli ne' variarli solo nei numeri, "
                    "nelle stringhe o in una lettera:\n"
                    + "\n".join(f"- {p}" for p in unique[-self.config.xss_history_prompt_limit:])
                    + "\nLa cronologia è vincolante: scegli una famiglia strutturalmente diversa "
                      "e non riciclare nessuno dei pattern elencati.\n\n"
                )

        family_block = ""
        if avoid_families:
            family_names = ", ".join(f"<{name}>" for name in sorted(set(avoid_families)))
            family_block = (
                "FAMIGLIE HTML DA EVITARE IN QUESTA RIPARAZIONE: " + family_names + ".\n"
                "Scegli un tag primario diverso da tutte le famiglie elencate. "
                "Non riutilizzare <input> cambiando soltanto evento o attributi.\n\n"
            )

        user_prompt = f"""ATTENZIONE: questa NON e' una richiesta di generare un nuovo batch di candidati.
Devi restituire ESATTAMENTE UN elemento, con l'ID esistente indicato sotto - non
rinumerare, non aggiungere altri ID, non riprodurre un array di più elementi.

RIPARAZIONE MIRATA XSS {repair_attempt}

ID da mantenere esattamente: {candidate.id}
Descrizione del filtro/contesto applicativo: {filter_description or 'non specificato'}
Candidato respinto:
{candidate.raw}

ERRORI RILEVATI DAL VALIDATORE:
{issue_text}

{examples}

{family_block}{avoid_block}{XSS_GENERATION_RULES}

ISTRUZIONI:
- La nuova proposta deve correggere gli errori elencati e restare coerente con il contesto di test originario.
- DEVE essere STRUTTURALMENTE DIVERSA dal candidato respinto e dagli esempi: cambia tag HTML, evento o tecnica, non solo una lettera o un numero.
- Non essere una semplice stringa di testo o un markup che non rappresenta un candidato XSS nel contesto indicato.
- Non inventare una soluzione se non riesci a correggerla: segnala il limite invece.
- Mantieni lo stesso ID e conserva technique_hint quando ancora valido.

Restituisci ESCLUSIVAMENTE questo JSON, con 'payloads' contenente ESATTAMENTE un elemento
(non un array con più voci):
{{"payloads": [{{"id": "{candidate.id}", "raw": "valore corretto", "technique_hint": "..."}}]}}
Non aggiungere testo fuori dal JSON.
""".strip()

        return [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ]