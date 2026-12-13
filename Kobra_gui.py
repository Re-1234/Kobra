"""Interfaccia grafica Flet (1.x) per Kobra - tema "Matrix".

Sfondo nero con pioggia di 0 e 1 verdi che scorrono. Raccoglie il tipo di
payload (XSS / SQLi / CMDi), una descrizione facoltativa che fa da filtro e,
solo per SQLi, il DBMS; poi chiama la pipeline esistente `orchestra(...)` e
mostra A SCHERMO SOLO I PAYLOAD. Tutti i dettagli (tecniche, note, scartati,
ecc.) restano nel file di report prodotto dalla pipeline.

IMPORTANTE (Flet 1.x): l'animazione e la generazione NON usano thread che
mutano i controlli (in Flet 1.x causa "dictionary changed size during
iteration"). La pioggia gira come task ASINCRONO sul loop di Flet e la pipeline
bloccante (Ollama) gira in un executor, aggiornando la UI solo sul loop.

NOTA (Flet 1.x): il Dropdown NON espone 'on_change'. L'evento di selezione e'
'on_select'. Usando 'on_change' il callback non viene mai collegato e i campi
non reagiscono alla scelta (es. il campo DBMS per SQLi non comparirebbe mai).

Prerequisiti:
    pip install -U flet       (testato su flet 1.1.x)
    Ollama in esecuzione con il modello llama3.2.

Posiziona questo file nella RADICE del progetto, accanto a Orchestrator.py, poi:
    python Kobra_gui.py
"""

from __future__ import annotations

import asyncio
import random
import traceback
from pathlib import Path

import flet as ft

# La GUI riusa la stessa pipeline della CLI: nessuna logica duplicata.
from Orchestrator import orchestra

# Etichetta mostrata -> vuln_type interno usato dalla pipeline.
VULN_LABELS = {"XSS": "xss", "SQLi": "sqli", "CMDi": "cmd_injection"}
DBMS_CHOICES = ["all", "mysql", "postgresql", "sqlite", "sqlserver"]

# Palette Matrix.
BG = "#000000"
GREEN = "#00FF41"
GREEN_DIM = "#0A3A12"
GREEN_MID = "#1FBF3A"
HEAD = "#CCFFCC"
PANEL_BG = "#060A06"

# Parametri della pioggia (riducili se risulta pesante su un PC lento).
RAIN_COLS = 46
RAIN_ROWS = 26
RAIN_TICK = 0.11  # secondi tra un fotogramma e l'altro


def _green_border() -> ft.OutlineInputBorder:
    return ft.OutlineInputBorder(side=ft.BorderSide(width=1, color=GREEN))


class MatrixRain:
    """Pioggia di 0/1 verdi come TASK ASINCRONO (niente thread: Flet 1.x reattivo)."""

    def __init__(self, page: ft.Page, cols: int = RAIN_COLS, rows: int = RAIN_ROWS):
        self.page = page
        self.cols = cols
        self.rows = rows
        self._running = False
        self._bits = [[random.choice("01") for _ in range(rows)] for _ in range(cols)]
        self._head = [random.randint(0, rows - 1) for _ in range(cols)]
        self._speed = [random.randint(1, 3) for _ in range(cols)]
        self._tail = [random.randint(6, rows) for _ in range(cols)]
        self._tick = 0
        self._columns = [
            ft.Text(spans=[], size=16, font_family="Courier New", selectable=False)
            for _ in range(cols)
        ]

    def control(self) -> ft.Control:
        row = ft.Row(
            controls=self._columns,
            alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
            vertical_alignment=ft.CrossAxisAlignment.START,
            expand=True,
        )
        return ft.Container(content=row, expand=True, bgcolor=BG, padding=6)

    def _render_column(self, c: int) -> None:
        head = self._head[c]
        tail = self._tail[c]
        spans = []
        for r in range(self.rows):
            dist = (head - r) % self.rows
            if dist == 0:
                color = HEAD
            elif dist < 3:
                color = GREEN
            elif dist < tail:
                color = GREEN_MID
            else:
                color = GREEN_DIM
            spans.append(ft.TextSpan(self._bits[c][r], ft.TextStyle(color=color, size=16)))
            spans.append(ft.TextSpan("\n"))
        self._columns[c].spans = spans

    async def run(self) -> None:
        """Loop asincrono: muta gli span e aggiorna, tutto sul loop di Flet."""
        self._running = True
        for c in range(self.cols):
            self._render_column(c)
        try:
            self.page.update()
        except Exception:
            return
        while self._running:
            self._tick += 1
            for c in range(self.cols):
                if self._tick % self._speed[c] != 0:
                    continue
                self._head[c] = (self._head[c] + 1) % self.rows
                self._bits[c][self._head[c]] = random.choice("01")
                self._render_column(c)
            try:
                self.page.update()
            except Exception:
                break
            await asyncio.sleep(RAIN_TICK)

    def stop(self) -> None:
        self._running = False


def main(page: ft.Page) -> None:
    page.title = "Kobra - Generazione Payload"
    page.bgcolor = BG
    page.padding = 0
    page.theme_mode = ft.ThemeMode.DARK

    rain = MatrixRain(page)

    # ---- Controlli --------------------------------------------------------
    def green_field(**kwargs) -> ft.TextField:
        return ft.TextField(
            color=GREEN,
            cursor_color=GREEN,
            border=_green_border(),
            label_style=ft.TextStyle(color=GREEN_MID),
            text_style=ft.TextStyle(font_family="Courier New"),
            **kwargs,
        )

    vuln_dd = ft.Dropdown(
        label="Tipo di payload",
        value="XSS",
        width=220,
        color=GREEN,
        border=_green_border(),
        label_style=ft.TextStyle(color=GREEN_MID),
        options=[ft.DropdownOption(key=k) for k in VULN_LABELS],
    )
    dbms_dd = ft.Dropdown(
        label="DBMS (richiesto per SQLi)",
        value="all",
        width=200,
        color=GREEN,
        border=_green_border(),
        label_style=ft.TextStyle(color=GREEN_MID),
        options=[ft.DropdownOption(key=d) for d in DBMS_CHOICES],
        visible=False,
    )
    desc_field = green_field(
        label="Descrizione / filtro (facoltativa)",
        multiline=True, min_lines=2, max_lines=4, width=760,
    )
    # Riga di aiuto che cambia in base all'injection selezionata.
    hint = ft.Text("", color=GREEN_MID, font_family="Courier New", size=12, italic=True)

    progress = ft.ProgressRing(visible=False, color=GREEN, width=22, height=22)
    status = ft.Text("", color=GREEN_MID, font_family="Courier New", size=13)
    payloads_box = ft.Column(spacing=10, scroll=ft.ScrollMode.AUTO)

    def _apply_vuln_fields() -> None:
        """Adatta i campi al tipo di injection selezionato."""
        is_sqli = vuln_dd.value == "SQLi"
        dbms_dd.visible = is_sqli
        if is_sqli:
            desc_field.label = "Descrizione del contesto (richiesta per SQLi)"
            hint.value = ("SQLi: scegli il DBMS e descrivi il contesto "
                          "(es. campo login, parametro id, ricerca...).")
        else:
            desc_field.label = "Descrizione / filtro (facoltativa)"
            hint.value = ("Descrizione facoltativa: filtra/orienta i payload "
                          "(es. 'event handler su immagine', 'bypass spazi').")

    def on_vuln_change(_: "ft.ControlEvent") -> None:
        _apply_vuln_fields()
        page.update()

    # Flet 1.x: il Dropdown usa 'on_select', NON 'on_change'.
    vuln_dd.on_select = on_vuln_change
    _apply_vuln_fields()  # stato iniziale coerente (XSS all'avvio)

    def payload_card(pid: str, original: str, obfuscated) -> ft.Control:
        rows = [
            ft.Text(f"[{pid}]", color=HEAD, font_family="Courier New", size=14, weight=ft.FontWeight.BOLD),
            ft.Text("ORIGINALE:", color=GREEN_MID, font_family="Courier New", size=12),
            ft.Text(original, color=GREEN, font_family="Courier New", size=14, selectable=True),
        ]
        if obfuscated:
            rows.append(ft.Text("OFFUSCATO:", color=GREEN_MID, font_family="Courier New", size=12))
            rows.append(ft.Text(obfuscated, color=GREEN, font_family="Courier New", size=14, selectable=True))
        return ft.Container(
            content=ft.Column(rows, spacing=3),
            bgcolor=PANEL_BG,
            border=ft.Border.all(1, GREEN_DIM),
            border_radius=6,
            padding=10,
        )

    def _run_orchestra() -> dict:
        """Chiamata BLOCCANTE (Ollama). Gira in un executor, non tocca la UI."""
        return orchestra(
            vuln_type=VULN_LABELS[vuln_dd.value],
            filter_description=(desc_field.value or "").strip() or None,
            dbms=dbms_dd.value,
        )

    async def on_generate(_: "ft.ControlEvent") -> None:
        if vuln_dd.value == "SQLi" and not (desc_field.value or "").strip():
            status.value = "Per SQLi inserisci una descrizione del contesto (campi, login, ...)."
            page.update()
            return

        gen_btn.disabled = True
        progress.visible = True
        status.value = "Generazione e offuscamento in corso..."
        payloads_box.controls = []
        page.update()

        try:
            # La pipeline bloccante gira in un thread dell'executor; il risultato
            # viene elaborato QUI sul loop, quindi la UI si muta solo sul loop.
            loop = asyncio.get_running_loop()
            res = await loop.run_in_executor(None, _run_orchestra)

            if res.get("rifiutato"):
                status.value = "Richiesta rifiutata: " + str(res.get("motivo_rifiuto", ""))
                payloads_box.controls = []
            else:
                gen = res.get("generazione")
                obf = res.get("offuscamento")
                obf_by_id = {it.original_id: it.obfuscated for it in (obf.items if obf else [])}
                cards = [
                    payload_card(p.id, p.raw, obf_by_id.get(p.id))
                    for p in (gen.payloads if gen else [])
                ]
                payloads_box.controls = cards or [
                    ft.Text("Nessun payload prodotto.", color=GREEN_MID, font_family="Courier New")
                ]
                file_txt = res.get("file_txt")
                status.value = (
                    f"Fatto: {len(cards)} payload. Dettagli completi nel file: {file_txt}"
                    if file_txt else f"Fatto: {len(cards)} payload."
                )
        except Exception as exc:
            payloads_box.controls = [
                ft.Text(f"ERRORE: {exc}", color="#FF5555", font_family="Courier New", selectable=True),
                ft.Text("Controlla che Ollama sia attivo con llama3.2.", color=GREEN_MID,
                        font_family="Courier New"),
                ft.Text(traceback.format_exc(), color=GREEN_DIM, font_family="Courier New", size=11,
                        selectable=True),
            ]
            status.value = "Errore."
        finally:
            progress.visible = False
            gen_btn.disabled = False
            page.update()

    gen_btn = ft.Button(
        "GENERA",
        on_click=on_generate,
        color=BG,
        bgcolor=GREEN,
        style=ft.ButtonStyle(shape=ft.RoundedRectangleBorder(radius=4)),
    )

    panel = ft.Container(
        content=ft.Column(
            [
                ft.Text("K O B R A", color=GREEN, size=30, weight=ft.FontWeight.BOLD,
                        font_family="Courier New"),
                ft.Text("Generazione di payload per penetration testing con LLM",
                        color=GREEN_MID, italic=True, font_family="Courier New", size=12),
                ft.Divider(color=GREEN_DIM),
                ft.Row([vuln_dd, dbms_dd], wrap=True),
                desc_field,
                hint,
                ft.Row([gen_btn, progress, status]),
                ft.Divider(color=GREEN_DIM),
                ft.Text("PAYLOAD GENERATI", color=GREEN, font_family="Courier New", size=14,
                        weight=ft.FontWeight.BOLD),
                payloads_box,
            ],
            spacing=12,
            scroll=ft.ScrollMode.AUTO,
        ),
        bgcolor=PANEL_BG,
        border=ft.Border.all(1, GREEN),
        border_radius=10,
        padding=20,
        margin=28,
        expand=True,
    )

    page.add(ft.Stack([rain.control(), panel], expand=True))
    try:
        page.on_disconnect = lambda _: rain.stop()
    except Exception:
        pass
    # Avvia la pioggia come task asincrono sul loop di Flet (NON un thread).
    page.run_task(rain.run)


if __name__ == "__main__":
    if hasattr(ft, "run"):
        ft.run(main)            # Flet 1.x (riscrittura, versione aggiornata)
    else:
        ft.app(target=main)     # Flet 0.x (serie stabile precedente)