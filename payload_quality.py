"""Controlli statici minimi per payload XSS in laboratorio.

Questi controlli individuano alcuni errori palesi, ma NON dimostrano che un
payload venga eseguito nel browser: il risultato dipende dal contesto HTML,
dal sink, dai filtri e dal comportamento del browser.
"""

from __future__ import annotations

import html
import re
from dataclasses import dataclass, field
from urllib.parse import unquote

_TAG_RE = re.compile(r"<\s*[a-z][a-z0-9:-]*\b", re.IGNORECASE)
_EVENT_RE = re.compile(r"\bon[a-z][a-z0-9_-]*\s*=", re.IGNORECASE)
_SCRIPT_RE = re.compile(r"<\s*script\b[^>]*>.*?<\s*/\s*script\s*>", re.IGNORECASE | re.DOTALL)
_JS_URL_RE = re.compile(r"\bjavascript\s*:", re.IGNORECASE)

XSS_GENERATION_RULES = """
VINCOLI DI QUALITA\' PER I CANDIDATI XSS (laboratorio locale autorizzato):
- Ogni campo raw deve essere un input XSS completo, non testo ordinario URL-encoded.
- Non produrre iframe che caricano soltanto una pagina esterna: questo non dimostra XSS.
- Non usare URL o risorse di host esterni; non leggere, trasmettere o modificare dati.
- Usa solo un effetto dimostrativo innocuo, ad esempio un semplice marker JavaScript.
- JavaScript e\' case-sensitive: non trasformare alert in ALERT o cambiare il case di altri identificatori JS.
- Il case-mixing, quando applicabile, deve limitarsi a nomi di tag/attributi HTML, non a funzioni/variabili JavaScript.
- Non codificare le parentesi del tag come entita\' HTML se il contesto e\' il normale corpo HTML: in quel contesto apparirebbero come testo.
- Ogni variante deve essere distinta e coerente con il contesto di inserimento dichiarato.
- Se non e\' possibile produrre una variante completa e coerente, non inventare testo: segnala il limite nel technique_hint.
""".strip()


@dataclass
class PayloadAssessment:
    status: str
    issues: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def plausible(self) -> bool:
        return self.status != "NON PLAUSIBILE"


def assess_xss_payload(value: str) -> PayloadAssessment:
    """Segnala output che non sembrano neppure un test XSS completo.

    La funzione lavora su una copia decodificata solo per riconoscere indicatori.
    Non modifica il payload originale e non assume che le codifiche vengano
    decodificate/re-interpretate dall'applicazione bersaglio.
    """
    if not isinstance(value, str) or not value.strip():
        return PayloadAssessment("NON PLAUSIBILE", ["Payload vuoto o non testuale."])

    raw = value.strip()
    html_decoded = html.unescape(raw)
    url_decoded = unquote(html_decoded)

    issues: list[str] = []
    notes: list[str] = []

    # Un tag scritto come entità HTML nel normale contesto di testo viene
    # visualizzato come testo: non viene automaticamente reinterpretato come tag.
    has_encoded_angle = bool(re.search(r"&(?:lt|#0*60|#x0*3c);", raw, re.IGNORECASE))
    has_raw_tag = bool(_TAG_RE.search(raw))
    has_decoded_tag = bool(_TAG_RE.search(url_decoded))

    has_script = bool(_SCRIPT_RE.search(url_decoded))
    has_event_handler = bool(_EVENT_RE.search(url_decoded))
    has_js_url = bool(_JS_URL_RE.search(url_decoded))

    if not has_raw_tag and has_encoded_angle:
        notes.append(
            "Il markup e' codificato come entita' HTML. Nel normale contesto di testo "
            "del browser viene mostrato come testo, non ri-analizzato automaticamente come HTML."
        )
    if has_encoded_angle and re.search(r"</\s*[a-z]", raw, re.IGNORECASE):
        issues.append(
            "Codifica incoerente: l'apertura del tag sembra codificata, mentre la chiusura e' letterale."
        )

    # iframe da solo crea/incorpora contenuto ma non prova un'esecuzione XSS.
    if has_decoded_tag and not (has_script or has_event_handler or has_js_url):
        issues.append(
            "Sono presenti tag HTML, ma non un trigger JavaScript riconoscibile: "
            "non e' sufficiente per classificare il valore come payload XSS."
        )

    if not has_decoded_tag and not (has_script or has_event_handler or has_js_url):
        issues.append(
            "Non contiene markup HTML, script, event handler o URL JavaScript riconoscibili. "
            "Sembra testo ordinario, non un payload XSS."
        )

    # JavaScript distingue maiuscole e minuscole: ALERT non e' window.alert.
    if re.search(r"\bALERT\s*\(", url_decoded):
        issues.append(
            "La funzione JavaScript e' scritta ALERT in maiuscolo: gli identificatori "
            "JavaScript sono case-sensitive e il built-in e' alert, non ALERT."
        )

    # onload su img dipende dal caricamento riuscito della risorsa indicata da src.
    img_tags = re.findall(r"<\s*img\b([^>]*)>", url_decoded, re.IGNORECASE | re.DOTALL)
    for attrs in img_tags:
        if re.search(r"\bonload\s*=", attrs, re.IGNORECASE):
            src_match = re.search(r"\bsrc\s*=\s*(['\"]?)([^\s>]+)\1", attrs, re.IGNORECASE)
            if src_match:
                src_value = src_match.group(2).strip("'\"` ")
                if src_value.lower() in {"x", "", "none", "null", "#"}:
                    notes.append(
                        "L'handler onload su img dipende dal caricamento riuscito della risorsa; "
                        "un src segnaposto come 'x' non garantisce l'evento load."
                    )

    if issues:
        return PayloadAssessment("NON PLAUSIBILE", issues, notes)

    notes.append(
        "La struttura supera solo i controlli statici minimi. Serve un test in browser "
        "nell'esatto contesto dell'applicazione per verificare l'esecuzione."
    )
    return PayloadAssessment("DA VERIFICARE IN BROWSER", issues, notes)
