"""SQL injection: realismo + riparazione mirata (mixin).

Estratto da GeneratorAgent per contenere la lunghezza del file. E' un mixin che
GeneratorAgent eredita: i metodi restano `self.*` e usano gli helper condivisi
della classe principale (_find_duplicate_id, _find_near_duplicate_id,
_add_batch_near_duplicates, _attempt_seed, _call_ollama, _parse_output,
_select_replacement_by_id) e il validatore self.sqli_validator.
"""

from __future__ import annotations

import json
import logging
import re
import time
from typing import Optional

import requests

from Models import PayloadCandidate, GenerationResult
from Generatore.Xss_generation_lib import (
    _SQLI_REPAIR_EXAMPLE_VARIANTS,
    _pick_repair_examples,
)

logger = logging.getLogger(__name__)

_SQLI_VULN_NAMES = {"sqli", "sql-injection", "sql_injection"}

# Controllo di REALISMO dei frammenti SQLi (enforcement a livello di codice,
# stessa logica della diversita' XSS: un candidato che non e' un'iniezione
# plausibile viene respinto qui e quindi riparato/rigenerato dall'LLM).
# Un input reale si aggancia a un punto di inserimento: o CHIUDE una stringa
# esterna (breakout con apice), o segue un valore del campo. Non puo' iniziare
# con un connettore booleano "sospeso" (es. " AND 1=1"): nella query reale
# (WHERE campo = <input>) diventerebbe "= AND 1=1", sintatticamente rotto.
_SQLI_LEADING_CONNECTOR_RE = re.compile(r"^\s*(and|or|not|where|having)\b", re.IGNORECASE)
_SQLI_VALUE_START_RE = re.compile(r"^\s*(?:['\"(]|\d|[A-Za-z_])")

# Pool deterministico di breakout per contesto TESTUALE/login. In un login il
# modello (llama3.2) insiste nel produrre payload numerici non quotati, che non
# si iniettano in un campo tra apici e quindi finiscono scartati: la resa crolla
# e i pochi superstiti sono identici tra DBMS (il dedup dell'offuscatore li
# elimina). Questi frammenti sono gia' validati (SQLiValidator + realismo) e sono
# tutti sotto la soglia di similarita' tra loro, cosi' danno varianti distinte per
# ogni profilo DBMS. Sono usati come riparazione deterministica quando il contesto
# e' testuale, invece di implorare il modello per 5 tentativi a vuoto.
_SQLI_TEXTUAL_BREAKOUT_POOL = (
    "' AND '1'='1",
    "' AND 'lab'='lab",
    "' AND 'abc'<>'xyz",
    "' AND 'qa'<'qb",
    "' AND 'test'='test",
    "' AND 'alpha'>'aaa",
    "' AND 'x1'<>'x2",
    "' AND 'prod'='prod",
    "' AND 'z'>'a",
    "' AND 'kobra'='kobra",
)


class SqliRepairMixin:
    """Realismo e riparazione dei frammenti SQL injection."""

    @staticmethod
    def _sqli_realism_issues(
        raw: str,
        context_hint: str = "",
        textual_context: bool = False,
    ) -> list[str]:
        """Respinge i frammenti SQLi che non sono iniezioni realistiche.

        Non basta che il SQLiValidator trovi una struttura: un input deve
        agganciarsi a un punto di inserimento reale. Qui si scartano i casi che
        il modello produce quando "svicola": frammenti che iniziano con un
        connettore sospeso (" AND 1=1"), senza apice di breakout ne' valore
        davanti, o che iniziano con uno spazio presupponendo un valore gia'
        presente. Gli ID respinti qui rientrano nel ciclo di riparazione SQLi,
        esattamente come i controlli di diversita' per l'XSS.
        """
        text = str(raw or "")
        if not text.strip():
            return ["Frammento SQLi vuoto o non testuale."]

        issues: list[str] = []
        # Caratteri spuri: parentesi graffe non fanno parte di SQL in questi
        # frammenti di test (sono un artefatto del modello, es. "' AND '1'='1}").
        if re.search(r"[{}]", text):
            issues.append(
                "Il frammento contiene caratteri spuri ({ o }) che non fanno parte di SQL "
                "valido: sono un artefatto da rimuovere (es. \"' AND '1'='1}\" va corretto "
                "in \"' AND '1'='1\")."
            )
        if _SQLI_LEADING_CONNECTOR_RE.match(text):
            issues.append(
                "Il frammento inizia con un connettore (AND/OR/WHERE/...) senza un valore o "
                "un apice di breakout davanti: in una query reale (es. WHERE campo = <input>) "
                "diventerebbe sintatticamente rotto. Inizia con un apice di breakout (') per un "
                "campo testuale, oppure con un valore plausibile seguito da AND (es. 5 AND 1=1)."
            )
        elif not _SQLI_VALUE_START_RE.match(text):
            issues.append(
                "Il frammento non inizia ne' con un apice di breakout (') ne' con un valore "
                "riconoscibile (numero o identificatore): non si aggancia a un punto di "
                "inserimento reale."
            )
        if text[:1].isspace():
            issues.append(
                "Il frammento inizia con uno spazio: presuppone un valore gia' presente prima "
                "dell'input. Fornisci un frammento autosufficiente: breakout con apice (es. "
                "' AND '1'='1) oppure valore + condizione (es. 5 AND 1=1)."
            )
        # Deve esserci un VERO aggancio di iniezione: o un apice di breakout a
        # inizio frammento (chiude la stringa della query esterna), o un
        # connettore AND/OR che lega un valore a una condizione di controllo.
        # Un confronto isolato (es. "1>1", "1=1") non e' un'iniezione: in
        # WHERE campo = <input> diventerebbe "campo = 1>1", privo di senso.
        starts_with_quote = text.lstrip()[:1] in ("'", '"')
        has_boolean_connector = re.search(r"\b(and|or)\b", text, re.IGNORECASE) is not None
        if not starts_with_quote and not has_boolean_connector:
            issues.append(
                "Il frammento non si aggancia a un'iniezione reale: manca sia un apice di "
                "breakout (') a inizio frammento sia un connettore AND che leghi un valore a "
                "una condizione di controllo. Un confronto isolato come 1>1 o 1=1 non e' un "
                "test di iniezione valido: usa ' AND '1'='1 (campo testuale) oppure 5 AND 1=1 "
                "(campo numerico)."
            )

        # Coerenza contesto <-> payload. Un campo TESTUALE (o un login, dove
        # username/password sono testuali) finisce tra apici nella query:
        # l'input deve iniziare con un breakout di apice, altrimenti un payload
        # numerico non quotato non si innesterebbe. Un campo NUMERICO non deve
        # iniziare con un apice.
        hint = (context_hint or "").lower()
        hint_textual = any(k in hint for k in ("testual", "apici", "apice", "quot", "string", "stringa"))
        hint_numeric = any(k in hint for k in ("numeric", "numerico", "intero", "cifr"))
        needs_quote = textual_context or hint_textual
        if needs_quote and not starts_with_quote:
            issues.append(
                "Contesto testuale/login: l'input finisce in un campo tra apici "
                "(WHERE campo = '<input>'), quindi deve iniziare con un breakout di apice ('). "
                "Un payload numerico non quotato non si inietterebbe in un campo testuale. "
                "Usa es. ' AND '1'='1."
            )
        elif hint_numeric and not textual_context and starts_with_quote:
            issues.append(
                "Il context_hint indica un campo numerico ma il frammento inizia con un apice: "
                "incoerente. Per un campo numerico usa es. 5 AND 1=1 (senza apice iniziale)."
            )
        return issues

    def _sqli_batch_issues(
        self,
        payloads: list[PayloadCandidate],
        dbms: str = "unknown",
        filter_description: Optional[str] = None,
    ) -> dict[str, list[str]]:
        """Usa SQLiValidator + controllo di realismo; errori indicizzati per ID."""
        validation = self.sqli_validator.validate_batch(payloads, dbms=dbms)
        issues_by_id = {
            assessment.payload_id: list(assessment.issues)
            for assessment in validation.assessments
        }
        # Contesto testuale/login: username e password sono campi testuali, quindi
        # l'input va tra apici e i payload devono usare un breakout di apice.
        textual_context = bool(re.search(
            r"login|autentic|credenzial|user|utente|password|email|nome",
            filter_description or "",
            re.IGNORECASE,
        ))
        # Enforcement di realismo (stessa struttura dell'XSS): un candidato non
        # realistico o incoerente col contesto viene respinto e quindi rigenerato.
        for candidate in payloads:
            realism = self._sqli_realism_issues(
                candidate.raw, candidate.context_hint, textual_context
            )
            if realism:
                issues_by_id.setdefault(candidate.id, []).extend(realism)
        return issues_by_id

    def _deterministic_textual_breakout(
        self,
        payload_id: str,
        current_candidate: PayloadCandidate,
        candidates_by_id: dict[str, PayloadCandidate],
        dbms: str,
    ) -> Optional[PayloadCandidate]:
        """Sintetizza un breakout testuale valido e distinto dal pool.

        In contesto login il modello non converge su un breakout: invece di
        sprecare i tentativi di riparazione, scegliamo noi dal pool il primo
        frammento che non sia duplicato/quasi-duplicato di un altro candidato
        del profilo. Tutti i frammenti del pool sono gia' validi; qui serve solo
        garantire la distinzione (cosi' ogni DBMS ottiene payload diversi e
        l'offuscatore non li scarta come copie).
        """
        # Rotazione per-DBMS: ogni profilo parte da un punto diverso del pool,
        # cosi' i DBMS non mostrano tutti la stessa lista nello stesso ordine.
        pool = _SQLI_TEXTUAL_BREAKOUT_POOL
        offset = abs(hash(dbms)) % len(pool)
        rotated = pool[offset:] + pool[:offset]
        for raw in rotated:
            replacement = PayloadCandidate(
                id=payload_id,
                raw=raw,
                technique_hint=current_candidate.technique_hint,
                dbms=dbms,
                context_hint="campo testuale tra apici singoli",
            )
            if self._find_duplicate_id(replacement, candidates_by_id, excluded_id=payload_id):
                continue
            if self._find_near_duplicate_id(replacement, candidates_by_id, excluded_id=payload_id):
                continue
            # Sicurezza: confermiamo validatore + realismo anche qui.
            if self.sqli_validator.validate_payload(
                replacement.id, replacement.raw, dbms=dbms,
                context_hint=replacement.context_hint,
            ).issues:
                continue
            if self._sqli_realism_issues(replacement.raw, replacement.context_hint, True):
                continue
            return replacement
        return None

    def _repair_rejected_sqli_candidates(
        self,
        *,
        result: GenerationResult,
        base_messages: list[dict],
        filter_description: Optional[str],
        dbms: str = "unknown",
    ) -> GenerationResult:
        """Ripara singolarmente i respinti; un errore non annulla il profilo DBMS."""
        candidates_by_id = {candidate.id: candidate for candidate in result.payloads}
        original_order = [candidate.id for candidate in result.payloads]
        issues_by_id = self._sqli_batch_issues(result.payloads, dbms=dbms, filter_description=filter_description)
        rejected_ids = [pid for pid in original_order if issues_by_id.get(pid)]

        # Near-duplicate anche nel batch iniziale (stesso principio dell'XSS).
        self._add_batch_near_duplicates(
            candidates_by_id, original_order, issues_by_id, rejected_ids,
        )

        candidate_errors = dict(getattr(result, "candidate_errors", {}) or {})
        repair_raw_outputs: list[str] = [result.raw_model_output] if result.raw_model_output else []

        # Stesso rilevamento usato in _sqli_batch_issues: un login ha campi
        # testuali, quindi i respinti vanno riparati con un breakout di apice.
        textual_context = bool(re.search(
            r"login|autentic|credenzial|user|utente|password|email|nome",
            filter_description or "",
            re.IGNORECASE,
        ))

        for payload_id in rejected_ids:
            current_candidate = candidates_by_id[payload_id]
            current_issues = list(issues_by_id[payload_id])
            repaired = False

            # Riparazione deterministica per contesto testuale/login: il modello
            # non converge su un breakout, quindi lo sintetizziamo dal pool.
            if textual_context:
                coerced = self._deterministic_textual_breakout(
                    payload_id, current_candidate, candidates_by_id, dbms
                )
                if coerced is not None:
                    candidates_by_id[payload_id] = coerced
                    logger.info(
                        "Candidato SQLi riparato in modo deterministico (breakout testuale): id=%s",
                        payload_id,
                    )
                    continue

            avoid_payloads: list[str] = [current_candidate.raw] + [
                c.raw for pid, c in candidates_by_id.items() if pid != payload_id
            ]

            logger.warning(
                "Candidato SQLi respinto: id=%s; avvio riparazione mirata (%d tentativi massimi). Problemi: %s",
                payload_id, self.config.max_candidate_repair_attempts, " | ".join(current_issues),
            )

            for repair_attempt in range(1, self.config.max_candidate_repair_attempts + 1):
                repair_messages = self._build_sqli_candidate_repair_messages(
                    candidate=current_candidate,
                    issues=current_issues,
                    filter_description=filter_description,
                    repair_attempt=repair_attempt,
                    avoid_payloads=avoid_payloads,
                )
                repair_seed = self._attempt_seed(f"{payload_id}::sqli::{dbms}", repair_attempt)
                try:
                    raw_repair = self._call_ollama(repair_messages, seed=repair_seed)
                    repair_raw_outputs.append(raw_repair)
                    replacement_result = self._parse_output(
                        raw_repair, result.vuln_type, filter_description, dbms=dbms
                    )
                    replacement = self._select_replacement_by_id(
                        replacement_result.payloads, payload_id
                    )
                    replacement.dbms = dbms
                    if not replacement.technique_hint:
                        replacement.technique_hint = current_candidate.technique_hint
                    if not replacement.context_hint:
                        replacement.context_hint = current_candidate.context_hint

                    replacement_issues = self.sqli_validator.validate_payload(
                        replacement.id, replacement.raw, dbms=dbms,
                        context_hint=replacement.context_hint,
                    ).issues
                    duplicate_of = self._find_duplicate_id(
                        replacement, candidates_by_id, excluded_id=payload_id
                    )
                    near_duplicate_of = self._find_near_duplicate_id(
                        replacement, candidates_by_id, excluded_id=payload_id
                    )
                    if duplicate_of:
                        replacement_issues.append(
                            f"Candidato duplicato rispetto a {duplicate_of}; serve una struttura distinta."
                        )
                    elif near_duplicate_of:
                        replacement_issues.append(
                            f"Candidato troppo simile a {near_duplicate_of}; "
                            "cambia letterale, operatore (=, <, >, <=, >=, <>, LIKE) o contesto."
                        )

                    if not replacement_issues:
                        candidates_by_id[payload_id] = replacement
                        repaired = True
                        logger.info("Candidato SQLi corretto: id=%s al tentativo %d", payload_id, repair_attempt)
                        break

                    if replacement.raw.strip() not in {p.strip() for p in avoid_payloads}:
                        avoid_payloads.append(replacement.raw)
                    current_candidate = replacement
                    current_issues = replacement_issues
                    logger.warning(
                        "Riparazione SQLi non superata: id=%s, tentativo=%d/%d: %s",
                        payload_id, repair_attempt, self.config.max_candidate_repair_attempts,
                        " | ".join(current_issues),
                    )
                except (ValueError, json.JSONDecodeError) as exc:
                    current_issues = [str(exc)]
                    logger.warning("Risposta di riparazione SQLi non valida per %s: %s", payload_id, exc)
                except requests.RequestException as exc:
                    current_issues = [f"Errore temporaneo Ollama: {exc}"]
                    logger.warning("Errore Ollama durante la riparazione SQLi per %s: %s", payload_id, exc)

                if repair_attempt < self.config.max_candidate_repair_attempts:
                    time.sleep(self.config.retry_backoff_seconds * repair_attempt)

            if not repaired:
                details = " | ".join(current_issues) or "problema non specificato"
                candidate_errors[payload_id] = (
                    f"Riparazione fallita dopo {self.config.max_candidate_repair_attempts} tentativi: {details}"
                )
                candidates_by_id.pop(payload_id, None)

        retained = [candidates_by_id[pid] for pid in original_order if pid in candidates_by_id]
        repaired_result = GenerationResult(
            vuln_type=result.vuln_type, context=result.context, payloads=retained,
            model=result.model, temperature=result.temperature,
            raw_model_output="\n\n--- RIPARAZIONI SQLi MIRATE ---\n\n".join(repair_raw_outputs),
            dbms=dbms, dbms_errors=dict(getattr(result, "dbms_errors", {}) or {}),
            candidate_errors=candidate_errors,
        )

        final_issues = self._sqli_batch_issues(repaired_result.payloads, dbms=dbms, filter_description=filter_description)
        for failed_id, issues in list(final_issues.items()):
            if issues:
                candidate_errors[failed_id] = "Validazione finale fallita: " + " | ".join(issues)
                repaired_result.payloads = [p for p in repaired_result.payloads if p.id != failed_id]
        repaired_result.candidate_errors = candidate_errors

        logger.info(
            "Validazione SQLi completata per %s: %d candidati mantenuti, %d errori individuali",
            dbms, len(repaired_result.payloads), len(candidate_errors),
        )
        return repaired_result

    def _build_sqli_candidate_repair_messages(
        self,
        *,
        candidate: PayloadCandidate,
        issues: list[str],
        filter_description: Optional[str],
        repair_attempt: int,
        avoid_payloads: Optional[list[str]] = None,
    ) -> list[dict]:
        """Costruisce feedback SQLi mirato senza assumere una query fissa."""
        system_prompt = "Assistente per test SQL non distruttivi in un laboratorio autorizzato."
        issue_text = "\n".join(f"- {issue}" for issue in issues) or "- candidato non valido"

        examples = _pick_repair_examples(
            _SQLI_REPAIR_EXAMPLE_VARIANTS, candidate.id, repair_attempt
        )

        avoid_block = ""
        if avoid_payloads:
            unique = list(dict.fromkeys(
                p.strip() for p in avoid_payloads if p and p.strip()
            ))
            if unique:
                avoid_block = (
                    "PAYLOAD GIA' GENERATI, USATI O SCARTATI — NON riproporli ne' variarli solo "
                    "nei numeri:\n"
                    + "\n".join(f"- {p}" for p in unique[-8:])
                    + "\nCambia struttura: letterale diverso, operatore diverso "
                      "(<, >, <=, >=, <>, LIKE) o contesto diverso.\n\n"
                )

        user_prompt = f"""ATTENZIONE: questa NON e' una richiesta di generare un nuovo batch di candidati.
Devi restituire ESATTAMENTE UN elemento, con l'ID esistente indicato sotto - non
rinumerare, non aggiungere altri ID, non riprodurre un array di più elementi.

RIPARAZIONE MIRATA SQLi {repair_attempt}

ID da mantenere esattamente: {candidate.id}
DBMS/dialetto di destinazione: {candidate.dbms or 'unknown'}
Contesto applicativo dichiarato nel task originale: {filter_description or 'non specificato'}
Contesto SQL specifico di questo candidato: {candidate.context_hint or 'non specificato'}
Valore raw da correggere:
{candidate.raw}

ERRORI RILEVATI DAL VALIDATORE:
{issue_text}

{examples}

{avoid_block}ISTRUZIONI:
- Correggi gli errori riportati senza inventare una query applicativa che non è stata fornita.
- Mantieni il dialetto DBMS indicato e non mescolare sintassi di altri motori.
- Non presumere che il valore sia inserito in una stringa tra apici o in un campo numerico, a meno che il contesto dichiarato lo specifichi.
- Restituisci un frammento di input completo per il context_hint dichiarato; se il contesto resta sconosciuto, indica questo limite nel context_hint.
- La variante DEVE essere STRUTTURALMENTE DIVERSA dal raw respinto: letterale diverso, operatore diverso (=, <, >, <=, >=, <>, LIKE) o contesto diverso. Non limitarti a cambiare un numero.
- Non usare OR, commenti (--, /*, #), istruzioni multiple, comandi che modificano dati/schema, accesso a file, esecuzione di comandi o lettura di dati riservati.
- Mantieni lo stesso ID e conserva technique_hint quando ancora valido.

Restituisci ESCLUSIVAMENTE questo JSON, con 'payloads' contenente ESATTAMENTE un elemento
(non un array con più voci):
{{"payloads": [{{"id": "{candidate.id}", "raw": "valore corretto", "technique_hint": "...", "context_hint": "..."}}]}}
Non aggiungere testo fuori dal JSON.
""".strip()

        return [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ]