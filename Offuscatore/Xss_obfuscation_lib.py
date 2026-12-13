"""Funzioni di supporto (pure) dell'Agente Offuscatore.

Questo file e' ora un semplice RI-ESPORTATORE: il contenuto e' stato diviso in
quattro moduli per contenere la lunghezza (era oltre 1300 righe in un unico file):

  - Obfuscation_core.py  -> primitive condivise (parsing HTML, encoding,
                            _detect_techniques, _validate_payload_shape, i
                            predicati di detect SQLi/cmd, il case-mixing e il
                            feedback correttivo)
  - Obfuscation_xss.py   -> fallback deterministici XSS
  - Obfuscation_sqli.py  -> fallback/builder SQLi
  - Obfuscation_cmd.py   -> builder/fallback command injection

La ri-esportazione e' ESPLICITA (import nome per nome) invece che dinamica, cosi'
gli analizzatori statici dell'editor (Pylance/PyCharm) riconoscono ogni simbolo e
non segnalano in rosso import come `from Offuscatore.Xss_obfuscation_lib import
_cmd_decode`. A runtime il comportamento e' identico a prima: qualunque simbolo
(anche con underscore) resta importabile da questo modulo.
"""

from __future__ import annotations

from Offuscatore.Obfuscation_core import (
    _ATTR_NAME_RE,
    _Attribute,
    _CASE_MIXING_PATTERNS,
    _CMD_ANCHOR_RE,
    _CMD_BACKSLASH_RE,
    _CMD_EMPTY_QUOTES_RE,
    _CMD_ENCODING_RE,
    _CMD_IFS_RE,
    _ENCODING_RE,
    _SQL_KEYWORDS_RE,
    _TAG_NAME_RE,
    _Tag,
    _VOID_ELEMENTS,
    _case_changed_js_identifier,
    _cmd_decode,
    _cmd_norm,
    _cmd_strip_lexical,
    _cmd_techniques_detected,
    _decode_backslash_u,
    _decode_common_encodings,
    _detect_techniques,
    _encoding_preserves_content,
    _extract_js_fragments,
    _extract_obfuscated_value,
    _has_html_identifier_case_change,
    _has_malformed_escape_sequences,
    _js_call_identifiers,
    _js_string_char_alphabet,
    _mixed_case_or_none,
    _scan_html,
    _sql_keyword_case_changed,
    _strip_js_strings_and_comments,
    _technique_feedback,
    _validate_payload_shape,
    _whitespace_kind_added,
    _xss_integrity_failure,
)
from Offuscatore.Obfuscation_xss import (
    _ENCODING_SCHEMES,
    _EVENT_HANDLER_VALUE_RE,
    _SCRIPT_BODY_VALUE_RE,
    _UNQUOTED_EVENT_HANDLER_VALUE_RE,
    _UNQUOTED_UNSAFE_CHARS,
    _deterministic_xss_fallback,
    _encode_char,
    _fallback_case_mixing,
    _fallback_concatenation,
    _fallback_encoding,
    _fallback_template_literal,
    _needs_quoting,
    _rewrite_first_js_region,
)
from Offuscatore.Obfuscation_sqli import (
    _SQLI_CANDIDATE_BUILDERS,
    _deterministic_sqli_fallback,
    _fallback_sql_case_mixing,
    _fallback_sql_encoding,
    _sql_case_mixing_candidates,
    _sql_encoding_candidates,
    _sql_inline_comment_candidates,
    _sql_whitespace_candidates,
)
from Offuscatore.Obfuscation_cmd import (
    _CMD_CANDIDATE_BUILDERS,
    _CMD_SEP_PREFIX_RE,
    _cmd_backslash_candidates,
    _cmd_brace_spans,
    _cmd_encoding_candidates,
    _cmd_first_word_outside_braces,
    _cmd_ifs_candidates,
    _cmd_quote_candidates,
    _deterministic_cmd_fallback,
)

# __all__ dichiara esplicitamente la superficie ri-esportata: elimina gli avvisi
# "importato ma non usato" sugli import qui sopra e rende chiaro cosa espone il
# modulo. Elenca ogni simbolo importato dai quattro moduli.
__all__ = [
    # Obfuscation_core
    "_ATTR_NAME_RE", "_Attribute", "_CASE_MIXING_PATTERNS", "_CMD_ANCHOR_RE",
    "_CMD_BACKSLASH_RE", "_CMD_EMPTY_QUOTES_RE", "_CMD_ENCODING_RE", "_CMD_IFS_RE",
    "_ENCODING_RE", "_SQL_KEYWORDS_RE", "_TAG_NAME_RE", "_Tag", "_VOID_ELEMENTS",
    "_case_changed_js_identifier", "_cmd_decode", "_cmd_norm", "_cmd_strip_lexical",
    "_cmd_techniques_detected", "_decode_backslash_u", "_decode_common_encodings",
    "_detect_techniques", "_encoding_preserves_content", "_extract_js_fragments",
    "_extract_obfuscated_value", "_has_html_identifier_case_change",
    "_has_malformed_escape_sequences", "_js_call_identifiers", "_js_string_char_alphabet",
    "_mixed_case_or_none", "_scan_html", "_sql_keyword_case_changed",
    "_strip_js_strings_and_comments", "_technique_feedback", "_validate_payload_shape",
    "_whitespace_kind_added", "_xss_integrity_failure",
    # Obfuscation_xss
    "_ENCODING_SCHEMES", "_EVENT_HANDLER_VALUE_RE", "_SCRIPT_BODY_VALUE_RE",
    "_UNQUOTED_EVENT_HANDLER_VALUE_RE", "_UNQUOTED_UNSAFE_CHARS",
    "_deterministic_xss_fallback", "_encode_char", "_fallback_case_mixing",
    "_fallback_concatenation", "_fallback_encoding", "_fallback_template_literal",
    "_needs_quoting", "_rewrite_first_js_region",
    # Obfuscation_sqli
    "_SQLI_CANDIDATE_BUILDERS", "_deterministic_sqli_fallback",
    "_fallback_sql_case_mixing", "_fallback_sql_encoding", "_sql_case_mixing_candidates",
    "_sql_encoding_candidates", "_sql_inline_comment_candidates", "_sql_whitespace_candidates",
    # Obfuscation_cmd
    "_CMD_CANDIDATE_BUILDERS", "_CMD_SEP_PREFIX_RE", "_cmd_backslash_candidates",
    "_cmd_brace_spans", "_cmd_encoding_candidates", "_cmd_first_word_outside_braces",
    "_cmd_ifs_candidates", "_cmd_quote_candidates", "_deterministic_cmd_fallback",
]