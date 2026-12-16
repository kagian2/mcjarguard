"""Tkinter GUI for MCJarGuard."""
from __future__ import annotations

import json
import zipfile
import logging
import logging.handlers
import os
import queue
import re
import subprocess
import sys
import threading
import time
import tkinter as tk
import urllib.request
import webbrowser
from tkinter import ttk, filedialog, messagebox

from . import VERSION
from . import engine as E
from . import report as REP
from . import quarantine as Q
from . import sigtools as SIG
from tkinter import simpledialog
from .locations import detect_locations
from .i18n import LANGUAGES, T, set_language
from .rules import CAT_LABELS
from . import themes as TH
from . import settings as S
from . import history as HIST

ASSETS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets")
# palette globals - (re)assigned by _apply_palette() whenever the theme changes
BG = PANEL = PANEL2 = BORDER = FG = MUTED = ACCENT = ACCENT_HI = ACCENT_FG = HEAD = SELECT = HOVER = STRIPE = ""
LOG_BG = EVC = ""
DANGER = OK = WARN = ""
VCOL: dict = {}
SCOL: dict = {}
DARK = True


def _apply_palette(name: str) -> dict:
    global BG, PANEL, PANEL2, BORDER, FG, MUTED, ACCENT, ACCENT_HI, ACCENT_FG, HEAD, SELECT, HOVER, STRIPE
    global LOG_BG, EVC, DANGER, OK, WARN, VCOL, SCOL, DARK
    t = TH.get(name)
    BG, PANEL, PANEL2, BORDER, FG, MUTED = t["bg"], t["panel"], t["panel2"], t["border"], t["fg"], t["muted"]
    ACCENT, ACCENT_HI, ACCENT_FG, HEAD = t["accent"], t["accent_hi"], t["accent_fg"], t["head"]
    SELECT, HOVER, STRIPE, LOG_BG, EVC = t["select"], t["hover"], t["stripe"], t["log_bg"], t["ev"]
    VCOL, SCOL, DARK = dict(t["verdicts"]), dict(t["severities"]), t["dark"]
    DANGER, OK, WARN = VCOL["MALICIOUS"], VCOL["CLEAN"], VCOL["SUSPICIOUS"]
    return t


def _settings_path() -> str:
    return os.path.join(E.data_dir(), "gui.json")


def _load_settings() -> dict:
    try:
        with open(_settings_path(), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _save_settings(d: dict) -> None:
    try:
        os.makedirs(os.path.dirname(_settings_path()), exist_ok=True)
        with open(_settings_path(), "w", encoding="utf-8") as f:
            json.dump(d, f, indent=2)
    except OSError:
        pass


_apply_palette(TH.DEFAULT)
FONT = ("Segoe UI", 10)
FONT_B = ("Segoe UI Semibold", 10)
MONO = ("Consolas", 10)
F_H1 = ("Segoe UI Semibold", 20)
F_H2 = ("Segoe UI Semibold", 14)
F_SM = ("Segoe UI", 9)


class App:
    def __init__(self, root: tk.Tk, initial_paths: list[str] | None = None):
        self.root = root
        root.title(f"MCJarGuard {VERSION} - Minecraft mod & plugin malware scanner")
        root.geometry("1200x820")
        root.minsize(900, 680)
        self.settings = S.load()
        set_language(self.settings.get("language") or "")
        self.theme_var = tk.StringVar(value=self.settings.get("theme") or TH.DEFAULT)
        self.tech_var = tk.BooleanVar(value=bool(self.settings.get("technical", False)))
        self.view = "home"
        self.last_duration = 0.0
        _apply_palette(self.theme_var.get())
        root.configure(bg=BG)
        self._set_icon()
        E.init_engine()
        self.deep = tk.BooleanVar(value=True)
        self.yara = tk.BooleanVar(value=True)
        self.reports: dict[str, E.FileReport] = {}
        self.q: queue.Queue = queue.Queue()
        self.scanning = False
        self.cancel_flag = False
        self.use_cache = tk.BooleanVar(value=True)
        self.filter_var = tk.StringVar(value="All")
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *a: self.view == "results" and self.refresh_table())
        self.status_var = tk.StringVar(value=T("Ready"))
        self.scan_started = 0.0
        self.scan_total = 0
        self.scan_done = 0
        self.bytes_total = 0
        self.bytes_done = 0
        self.sizes: dict[str, int] = {}
        self.threats_live = 0
        self.current_file = ""
        self.phase = "idle"
        self.log_records: list[tuple[str, str, str]] = []
        self.log_level = tk.StringVar(value="Info +")
        self.log_search = tk.StringVar()
        self.autoscroll = tk.BooleanVar(value=True)
        self._setup_file_log()
        self._style()
        self._menu()
        self._layout()
        self._load_locations()
        self._enable_dnd()
        self.log("INFO", f"MCJarGuard {VERSION} started - logs: {self.log_dir}")
        i = SIG.info()
        self.log("INFO", f"Engine: {i['string_rules']} string rules, {i['api_rules']} API rules, "
                         f"{i['named_families']} named + {i['generic_families']} behaviour families, "
                         f"YARA {i['yara_rules']} rules ({i['yara_status']})")
        self.log("INFO", f"Detected {len(self.locations)} Minecraft location(s): " +
                 ", ".join(l for l, _ in self.locations[:8]))
        self.show_view("home")
        root.after(60, self._poll)
        root.protocol("WM_DELETE_WINDOW", self._on_close)
        paths = [p for p in (initial_paths or []) if os.path.exists(p)]
        if paths:   # opened from the Explorer right-click menu
            root.after(250, lambda: self.start_scan(paths))
        if sys.platform == "darwin":
            # Finder "Open With", drops on the Dock icon and double-clicks arrive as Apple events, not argv
            try:
                root.createcommand("::tk::mac::OpenDocument", lambda *p: root.after(50, lambda: self.start_scan(list(p))))
                root.createcommand("::tk::mac::ShowPreferences", lambda: self.settings_dialog())
            except tk.TclError:
                pass
        root.after(2000, self._startup_checks)

    # ------------------------------------------------------------------ UI
    def _set_icon(self):
        try:
            if sys.platform == "win32":
                import ctypes
                ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("MCJarGuard.Scanner")
                self.root.iconbitmap(default=os.path.join(ASSETS, "mcjarguard.ico"))
            self._icons = [tk.PhotoImage(file=os.path.join(ASSETS, f"icon-{n}.png")) for n in (16, 32, 48, 64, 256)]
            self.root.iconphoto(True, *self._icons)
        except Exception:
            self._icons = []
        try:
            self.logo_img = tk.PhotoImage(file=os.path.join(ASSETS, "logo-48.png"))
            self.logo_big = tk.PhotoImage(file=os.path.join(ASSETS, "logo-128.png"))
        except Exception:
            self.logo_img = self.logo_big = None

    def _style(self):
        st = ttk.Style(self.root)
        st.theme_use("clam")
        flat = dict(bordercolor=BORDER, lightcolor=PANEL2, darkcolor=PANEL2)
        st.configure(".", background=BG, foreground=FG, fieldbackground=PANEL, bordercolor=BORDER,
                     lightcolor=BORDER, darkcolor=BORDER, troughcolor=PANEL, font=FONT, focuscolor=ACCENT)
        st.configure("TFrame", background=BG)
        st.configure("Panel.TFrame", background=PANEL)
        st.configure("TLabel", background=BG, foreground=FG)
        st.configure("Muted.TLabel", background=BG, foreground=MUTED)
        st.configure("Panel.TLabel", background=PANEL, foreground=FG)
        st.configure("Title.TLabel", background=BG, foreground=HEAD, font=("Segoe UI Semibold", 17))
        st.configure("TButton", background=PANEL2, foreground=FG, borderwidth=1, padding=(14, 7), focusthickness=0,
                     relief="flat", **flat)
        st.map("TButton", background=[("disabled", PANEL), ("pressed", SELECT), ("active", HOVER)],
               foreground=[("disabled", MUTED)], bordercolor=[("active", ACCENT)])
        st.configure("Accent.TButton", background=ACCENT, foreground=ACCENT_FG, bordercolor=ACCENT,
                     lightcolor=ACCENT, darkcolor=ACCENT, font=FONT_B)
        st.map("Accent.TButton", background=[("disabled", PANEL2), ("pressed", ACCENT), ("active", ACCENT_HI)],
               foreground=[("disabled", MUTED)], bordercolor=[("active", ACCENT_HI)])
        st.configure("Danger.TButton", background=DANGER, foreground="#ffffff" if DARK else "#ffffff",
                     bordercolor=DANGER, lightcolor=DANGER, darkcolor=DANGER, font=FONT_B)
        st.map("Danger.TButton", background=[("disabled", PANEL2), ("active", VCOL["LIKELY MALICIOUS"])],
               foreground=[("disabled", MUTED)])
        st.configure("Ghost.TButton", background=BG, foreground=MUTED, bordercolor=BG, lightcolor=BG, darkcolor=BG,
                     padding=(10, 6))
        st.map("Ghost.TButton", background=[("active", HOVER)], foreground=[("active", HEAD)])
        for base in ("TButton", "Accent.TButton", "Danger.TButton"):
            st.configure("Sm." + base, padding=(10, 4), font=("Segoe UI", 9))
        st.configure("Ph.TEntry", foreground=MUTED, fieldbackground=PANEL, padding=6)
        st.configure("Big.Accent.TButton", padding=(26, 11), font=("Segoe UI Semibold", 11))
        st.configure("List.Treeview", background=PANEL, fieldbackground=PANEL, foreground=FG, rowheight=32,
                     borderwidth=0, font=FONT, indent=6)
        st.layout("List.Treeview", [("Treeview.treearea", {"sticky": "nswe"})])
        st.map("List.Treeview", background=[("selected", SELECT)], foreground=[("selected", HEAD)])
        st.configure("Treeview", background=PANEL, fieldbackground=PANEL, foreground=FG, rowheight=30, borderwidth=0,
                     relief="flat")
        st.layout("Treeview", [("Treeview.treearea", {"sticky": "nswe"})])
        st.map("Treeview", background=[("selected", SELECT)], foreground=[("selected", HEAD)])
        st.configure("Treeview.Heading", background=PANEL2, foreground=MUTED, relief="flat", font=("Segoe UI Semibold", 9),
                     padding=(8, 6), borderwidth=0, **flat)
        st.map("Treeview.Heading", background=[("active", HOVER)], foreground=[("active", HEAD)])
        st.configure("TNotebook", background=BG, borderwidth=0, tabmargins=(0, 0, 0, 0))
        st.configure("TNotebook.Tab", background=BG, foreground=MUTED, padding=(16, 7), borderwidth=0,
                     font=("Segoe UI Semibold", 9), lightcolor=BG, bordercolor=BG)
        st.map("TNotebook.Tab", background=[("selected", PANEL), ("active", HOVER)],
               foreground=[("selected", ACCENT), ("active", HEAD)],
               lightcolor=[("selected", ACCENT)], bordercolor=[("selected", BORDER)])
        st.configure("TEntry", fieldbackground=PANEL, foreground=FG, insertcolor=FG, padding=6, **flat)
        st.map("TEntry", bordercolor=[("focus", ACCENT)], lightcolor=[("focus", ACCENT)])
        st.configure("TCombobox", fieldbackground=PANEL, background=PANEL2, foreground=FG, arrowcolor=MUTED,
                     padding=5, **flat)
        st.map("TCombobox", fieldbackground=[("readonly", PANEL)], foreground=[("readonly", FG)],
               bordercolor=[("focus", ACCENT)], arrowcolor=[("active", ACCENT)])
        st.configure("TMenubutton", background=PANEL2, foreground=FG, padding=(10, 4), relief="flat",
                     arrowcolor=MUTED, **flat)
        st.map("TMenubutton", background=[("active", HOVER)])
        st.configure("TCheckbutton", background=BG, foreground=FG, indicatorbackground=PANEL,
                     indicatorforeground=ACCENT)
        st.map("TCheckbutton", background=[("active", BG)], indicatorbackground=[("selected", PANEL)])
        for name, col in (("Big", ACCENT), ("Threat", DANGER), ("Done", OK)):
            st.configure(f"{name}.Horizontal.TProgressbar", background=col, troughcolor=PANEL2, borderwidth=0,
                         thickness=8, lightcolor=col, darkcolor=col, bordercolor=PANEL2)
        st.configure("TPanedwindow", background=BG)
        st.configure("Sash", sashthickness=6, gripcount=0, background=BG)
        for orient in ("Vertical", "Horizontal"):
            st.configure(f"{orient}.TScrollbar", background=PANEL2, troughcolor=PANEL, arrowcolor=MUTED,
                         borderwidth=0, relief="flat", **flat, arrowsize=12)
            st.map(f"{orient}.TScrollbar", background=[("active", HOVER)])
        self.root.option_add("*TCombobox*Listbox.background", PANEL)
        self.root.option_add("*TCombobox*Listbox.foreground", FG)
        self.root.option_add("*TCombobox*Listbox.selectBackground", SELECT)
        self.root.option_add("*TCombobox*Listbox.selectForeground", HEAD)
        self.root.configure(bg=BG)

    def set_theme(self, name: str | None = None):
        """Switch theme live: rebuild every widget with the new palette (results and log are kept)."""
        name = name or self.theme_var.get()
        self.theme_var.set(name)
        self.settings["theme"] = name
        S.update(theme=name)
        _apply_palette(name)
        sel = list(self.tree.selection()) if hasattr(self, "tree") and self.tree.winfo_exists() else []
        keep = {}
        for w in ("phase_lbl", "file_lbl", "pct_lbl", "detail_lbl", "threat_lbl", "speed_lbl"):
            if hasattr(self, w):
                keep[w] = (getattr(self, w).cget("text"), getattr(self, w).cget("fg"))
        bar = (self.bar["value"], self.bar.cget("style")) if hasattr(self, "bar") and self.bar.winfo_exists() else None
        tab = self.nb.index("current") if hasattr(self, "nb") and self.nb.winfo_exists() else 0
        for w in self.root.winfo_children():
            if not isinstance(w, tk.Toplevel):
                w.destroy()
        self._style()
        self._menu()
        self._layout()
        view = self.view
        self._load_locations()
        self.refresh_table()
        self._update_tiles()
        self.show_view(view)
        if self._log_open():
            self.logwin.destroy()
            self.open_log()
        for w, (txt, fg) in keep.items():
            getattr(self, w).configure(text=txt)
            if w == "threat_lbl":
                st_ = getattr(self, "_threat_state", "")
                getattr(self, w).configure(fg={"danger": DANGER, "warn": WARN, "ok": OK}.get(st_, MUTED))
        if bar:
            self.bar.configure(value=bar[0], style=bar[1])
        if sel and all(self.tree.exists(i) for i in sel):
            self.tree.selection_set(sel)
            self.tree.see(sel[0])
        else:
            self.show_summary()
        try:
            self.nb.select(tab)
        except tk.TclError:
            pass
        self.log("INFO", f"Theme: {name}")

    def _menu(self):
        mb = tk.Menu(self.root, bg=PANEL, fg=FG, activebackground=SELECT, activeforeground=HEAD, tearoff=0)

        def sub(parent=mb):
            return tk.Menu(parent, tearoff=0, bg=PANEL, fg=FG, activebackground=SELECT, activeforeground=HEAD,
                           selectcolor=ACCENT, borderwidth=0)
        f = sub()
        f.add_command(label=T("Scan my Minecraft folders"), command=self.quick_scan, accelerator="F5")
        f.add_command(label=T("Scan files..."), command=self.pick_files, accelerator="Ctrl+O")
        f.add_command(label=T("Scan a folder..."), command=self.pick_folder, accelerator="Ctrl+D")
        f.add_command(label=T("Scan a GitHub project..."), command=self.github_dialog, accelerator="Ctrl+G")
        self.loc_menu = sub(f)
        f.add_cascade(label=T("Scan a detected location"), menu=self.loc_menu)
        f.add_separator()
        ex = sub(f)
        ex.add_command(label=T("Open HTML report"), command=self.html_report_all)
        ex.add_separator()
        ex.add_command(label=T("Save HTML..."), command=lambda: self.export("html"))
        ex.add_command(label=T("Save JSON..."), command=lambda: self.export("json"))
        ex.add_command(label=T("Save CSV..."), command=lambda: self.export("csv"))
        f.add_cascade(label=T("Report"), menu=ex)
        f.add_separator()
        f.add_command(label=T("New scan"), command=self.new_scan, accelerator="Ctrl+N")
        f.add_command(label=T("Exit"), command=self._on_close)
        mb.add_cascade(label=T("File"), menu=f)
        v = sub()
        th = sub(v)
        for name in TH.THEMES:
            th.add_radiobutton(label=name, variable=self.theme_var, value=name, command=self.set_theme)
        v.add_cascade(label=T("Theme"), menu=th)
        v.add_checkbutton(label=T("Technical details"), variable=self.tech_var, command=self._toggle_tech)
        v.add_command(label=T("Activity log"), command=self.open_log, accelerator="Ctrl+L")
        mb.add_cascade(label=T("View"), menu=v)
        t = sub()
        t.add_command(label=T("Quarantine..."), command=self.quarantine_manager)
        t.add_command(label=T("Scan history..."), command=self.history_window, accelerator="Ctrl+H")
        t.add_separator()
        t.add_command(label=T("Protection..."), command=lambda: self.settings_dialog("Protection"))
        t.add_command(label=T("Exclusions..."), command=lambda: self.settings_dialog("Exclusions"))
        t.add_command(label=T("Settings..."), command=self.settings_dialog)
        t.add_separator()
        t.add_checkbutton(label=T("Deep analysis"), variable=self.deep)
        t.add_checkbutton(label=T("YARA rules"), variable=self.yara, command=self.reload_signatures)
        t.add_checkbutton(label=T("Reuse earlier results (cache)"), variable=self.use_cache)
        t.add_command(label=T("Clear cache"), command=self.clear_cache)
        t.add_separator()
        sg = sub(t)
        sg.add_command(label=T("Update signatures now"), command=self.update_signatures)
        sg.add_command(label=T("Database info"), command=self.sig_info)
        sg.add_command(label=T("Import hash list (MalwareBazaar CSV / txt)..."), command=self.import_hashes)
        sg.add_command(label=T("Add feed URL..."), command=self.add_feed)
        sg.add_command(label=T("Update feeds"), command=self.refresh_feeds)
        sg.add_separator()
        sg.add_command(label=T("Edit custom signatures..."), command=self.edit_signatures)
        sg.add_command(label=T("Open YARA rules folder"), command=self.open_yara_dir)
        sg.add_command(label=T("Reload"), command=self.reload_signatures)
        t.add_cascade(label=T("Signatures"), menu=sg)
        mb.add_cascade(label=T("Tools"), menu=t)
        h = sub()
        h.add_command(label=T("How verdicts work"), command=self.help_verdicts)
        h.add_command(label=T("Report a wrong result..."), command=self.report_problem)
        h.add_command(label=T("Check for updates"), command=lambda: self.check_updates(manual=True))
        h.add_separator()
        h.add_command(label=T("About MCJarGuard"), command=self.about)
        mb.add_cascade(label=T("Help"), menu=h)
        self.root.config(menu=mb)
        self.root.bind("<Control-o>", lambda e: self.pick_files())
        self.root.bind("<Control-d>", lambda e: self.pick_folder())
        self.root.bind("<Control-n>", lambda e: self.new_scan())
        self.root.bind("<Control-l>", lambda e: self.open_log())
        self.root.bind("<Control-h>", lambda e: self.history_window())
        self.root.bind("<Control-g>", lambda e: self.github_dialog())
        self.root.bind("<F5>", lambda e: self.quick_scan())

    # ------------------------------------------------------------------ layout
    def _dot(self, col: str, size: int = 14, r: float = 4.6) -> tk.PhotoImage:
        img = tk.PhotoImage(width=size, height=size)
        c = (size - 1) / 2
        for y in range(size):
            row = [x for x in range(size) if (x - c) ** 2 + (y - c) ** 2 <= r * r]
            if row:
                img.put(col, to=(row[0], y, row[-1] + 1, y + 1))
        return img

    def _layout(self):
        self.dots = {v: self._dot(c) for v, c in VCOL.items()}
        self.dot_none = tk.PhotoImage(width=14, height=14)
        # ---- slim header: brand only ----
        top = tk.Frame(self.root, bg=BG)
        top.pack(fill="x", padx=24, pady=(14, 0))
        if self.logo_img is not None:
            self.logo_sm = self.logo_img.subsample(2) if self.logo_img.width() >= 48 else self.logo_img
            tk.Label(top, image=self.logo_sm, bg=BG).pack(side="left", padx=(0, 8))
        tk.Label(top, text="MCJarGuard", bg=BG, fg=HEAD, font=("Segoe UI Semibold", 12)).pack(side="left")
        self.top_right = tk.Frame(top, bg=BG)
        self.top_right.pack(side="right")

        bar = tk.Frame(self.root, bg=BG)
        bar.pack(side="bottom", fill="x", padx=24, pady=(0, 10))
        self.main = tk.Frame(self.root, bg=BG)
        self.main.pack(fill="both", expand=True)
        self._build_home()
        self.root.bind("<FocusIn>", lambda e: self.view == "home" and e.widget is self.root and self.refresh_tiles(),
                       add="+")
        self._build_scanning()
        self._build_results()

        tk.Label(bar, textvariable=self.status_var, bg=BG, fg=MUTED, font=F_SM, anchor="w").pack(side="left")
        self.update_lbl = self._link(bar, "", lambda: webbrowser.open(self.update_url), font=F_SM)
        self.update_url = ""
        lg = tk.Label(bar, text=T("Activity log"), bg=BG, fg=MUTED, font=F_SM, cursor="hand2")
        lg.pack(side="right")
        lg.bind("<Button-1>", lambda e: self.open_log())
        lg.bind("<Enter>", lambda e: lg.configure(fg=ACCENT))
        lg.bind("<Leave>", lambda e: lg.configure(fg=MUTED))

        self.ctx_menu = tk.Menu(self.root, tearoff=0, bg=PANEL, fg=FG, activebackground=SELECT, activeforeground=HEAD)
        self._fill_more_menu(self.ctx_menu)

    def _link(self, parent, text, cmd, bg=None, fg=None, font=None):
        bg = bg or BG
        lb = tk.Label(parent, text=text, bg=bg, fg=fg or ACCENT, font=font or FONT, cursor="hand2")
        lb.bind("<Button-1>", lambda e: cmd())
        lb.bind("<Enter>", lambda e: lb.configure(font=(font or FONT) + ("underline",)))
        lb.bind("<Leave>", lambda e: lb.configure(font=font or FONT))
        return lb

    # ---- home ----
    def _build_home(self):
        h = self.home = tk.Frame(self.main, bg=BG)
        col = tk.Frame(h, bg=BG)
        col.place(relx=0.5, rely=0.47, anchor="center")
        tk.Label(col, text=T("Check your mods and plugins"), bg=BG, fg=HEAD, font=F_H1).pack()
        tk.Label(col, text=T("MCJarGuard looks inside .jar files for stealers, RATs and backdoors without running them."),
                 bg=BG, fg=MUTED, font=FONT).pack(pady=(6, 26))
        self.drop = tk.Canvas(col, width=600, height=140, bg=BG, highlightthickness=0, cursor="hand2")
        self.drop.pack()
        self._draw_drop(False)
        for ev, hot in (("<Enter>", True), ("<Leave>", False)):
            self.drop.bind(ev, lambda e, hot=hot: self._draw_drop(hot))
        self.drop.bind("<Button-1>", lambda e: self.pick_files())
        acts = tk.Frame(col, bg=BG)
        acts.pack(pady=(26, 0))
        ttk.Button(acts, text=T("Scan my Minecraft folders"), style="Big.Accent.TButton",
                   command=self.quick_scan).pack()
        self.loc_lbl = tk.Label(col, text="", bg=BG, fg=MUTED, font=F_SM, wraplength=560, justify="center")
        self.loc_lbl.pack(pady=(10, 0))
        alt = tk.Frame(col, bg=BG)
        alt.pack(pady=(4, 0))
        self._link(alt, "Choose files", self.pick_files, font=F_SM).pack(side="left")
        tk.Label(alt, text="  or  ", bg=BG, fg=MUTED, font=F_SM).pack(side="left")
        self._link(alt, "choose a folder", self.pick_folder, font=F_SM).pack(side="left")
        tk.Label(alt, text="  or  ", bg=BG, fg=MUTED, font=F_SM).pack(side="left")
        self._link(alt, "check a GitHub project", self.github_dialog, font=F_SM).pack(side="left")
        # scan options, right under the scan actions
        opts = tk.Frame(col, bg=BG)
        opts.pack(pady=(14, 0))
        for lbl, var, cmd in ((T("Deep analysis"), self.deep, None),
                              (T("YARA rules"), self.yara, self.reload_signatures),
                              (T("Reuse earlier results (cache)"), self.use_cache, None)):
            ttk.Checkbutton(opts, text=lbl, variable=var, command=cmd).pack(side="left", padx=9)
        # tools as buttons, each showing its current state
        tk.Frame(col, bg=BORDER, height=1, width=600).pack(pady=(22, 14))
        grid = tk.Frame(col, bg=BG)
        grid.pack()
        self.tiles = {}
        specs = (("protect", T("Real-time protection"), self.toggle_protection),
                 ("quar", T("Quarantine"), self.quarantine_manager),
                 ("hist", T("Scan history"), self.history_window),
                 ("excl", T("Exclusions"), lambda: self.settings_dialog("Exclusions")),
                 ("sigs", T("Signatures"), self.update_signatures),
                 ("settings", T("Settings"), self.settings_dialog))
        for i, (key, title, cmd) in enumerate(specs):
            self.tiles[key] = self._tile(grid, title, cmd)
            self.tiles[key][0].grid(row=i // 3, column=i % 3, padx=5, pady=5, sticky="nsew")
        self.refresh_tiles()

    def _tile(self, parent, title: str, cmd):
        fr = tk.Frame(parent, bg=PANEL, highlightthickness=1, highlightbackground=BORDER, cursor="hand2",
                      width=190, height=58)
        fr.pack_propagate(False)
        head = tk.Frame(fr, bg=PANEL)
        head.pack(fill="x", padx=12, pady=(9, 0))
        dot = tk.Label(head, bg=PANEL, image=self.dot_none)
        dot.pack(side="left", padx=(0, 6))
        tk.Label(head, text=title, bg=PANEL, fg=HEAD, font=FONT_B, anchor="w").pack(side="left")
        sub = tk.Label(fr, text="", bg=PANEL, fg=MUTED, font=F_SM, anchor="w")
        sub.pack(fill="x", padx=12)

        def hover(on):
            fr.configure(highlightbackground=ACCENT if on else BORDER)
        for wdg in (fr, head, dot, sub, *head.winfo_children()):
            wdg.bind("<Button-1>", lambda e: cmd())
            wdg.bind("<Enter>", lambda e: hover(True))
            wdg.bind("<Leave>", lambda e: hover(False))
        return fr, dot, sub

    def refresh_tiles(self):
        """Fill each home-screen tile with its current state (cheap: no scanning, no network)."""
        if not getattr(self, "tiles", None):
            return
        from . import watcher as WT
        from . import exclusions as X

        def put(key, text, verdict=None):
            _fr, dot, sub = self.tiles[key]
            sub.configure(text=text)
            dot.configure(image=self.dots.get(verdict, self.dot_none) if verdict else self.dot_none)
        try:
            on = WT.is_running()
        except Exception:  # noqa: BLE001
            on = False
        put("protect", T("On - watching your folders") if on else T("Off - click to turn on"),
            "CLEAN" if on else "SUSPICIOUS")
        try:
            n = len(Q.load_index())
        except Exception:  # noqa: BLE001
            n = 0
        put("quar", T("Empty") if not n else T("{n} file(s) isolated").format(n=n))
        try:
            n = len(HIST.list_ids())
            put("hist", T("{n} scan(s) saved").format(n=n) if n else T("No scans yet"))
        except Exception:  # noqa: BLE001
            put("hist", "")
        try:
            n = len(X.summary(self.settings))
        except Exception:  # noqa: BLE001
            n = 0
        put("excl", T("Nothing excluded") if not n else T("{n} item(s)").format(n=n))
        put("sigs", T("Click to update now"))
        put("settings", T("Online checks, language, more"))

    def toggle_protection(self):
        from . import watcher as WT
        from . import integrate as INT
        try:
            if WT.is_running():
                if not messagebox.askyesno(T("Real-time protection"),
                                           T("Turn off real-time protection? New mods and plugins won't be checked "
                                             "until you turn it back on."), parent=self.root):
                    return
                WT.stop_running()
                INT.set_autostart(False)
                self.log("INFO", "Background protection stopped")
            else:
                INT.set_autostart(True)
                INT.start_watcher()
                self.log("INFO", "Background protection started")
        except OSError as ex:
            messagebox.showerror(T("Real-time protection"), str(ex), parent=self.root)
        self.root.after(1500, self.refresh_tiles)

    def _draw_drop(self, hot: bool):
        c = self.drop
        c.delete("all")
        w, h, r = 600, 140, 14
        col = ACCENT if hot else BORDER
        fill = PANEL if hot else BG
        pts = []
        for cx, cy, a0 in ((w - r - 1, r + 1, 270), (w - r - 1, h - r - 1, 0), (r + 1, h - r - 1, 90), (r + 1, r + 1, 180)):
            import math
            for k in range(0, 91, 10):
                a = math.radians(a0 + k)
                pts += [cx + r * math.cos(a), cy + r * math.sin(a)]
        c.create_polygon(pts, fill=fill, outline=col, width=2, dash=(6, 5), smooth=False)
        c.create_text(w / 2, h / 2 - 12, text=T("Drop .jar files or folders here"), fill=HEAD if hot else FG,
                      font=("Segoe UI Semibold", 12))
        c.create_text(w / 2, h / 2 + 16, text=T("or click to choose files"), fill=MUTED, font=F_SM)

    # ---- scanning ----
    def _build_scanning(self):
        s = self.scanv = tk.Frame(self.main, bg=BG)
        col = tk.Frame(s, bg=BG, width=600)
        col.place(relx=0.5, rely=0.42, anchor="center")
        self.phase_lbl = tk.Label(col, text=T("Scanning"), bg=BG, fg=HEAD, font=F_H1, anchor="w")
        self.phase_lbl.pack(fill="x")
        self.file_lbl = tk.Label(col, text="", bg=BG, fg=MUTED, font=F_SM, anchor="w", width=84)
        self.file_lbl.pack(fill="x", pady=(4, 18))
        row = tk.Frame(col, bg=BG)
        row.pack(fill="x")
        self.bar = ttk.Progressbar(row, mode="determinate", style="Big.Horizontal.TProgressbar", maximum=1000,
                                   length=540)
        self.bar.pack(side="left", fill="x", expand=True)
        self.pct_lbl = tk.Label(row, text="", bg=BG, fg=HEAD, font=FONT_B, width=5, anchor="e")
        self.pct_lbl.pack(side="right")
        self.detail_lbl = tk.Label(col, text="", bg=BG, fg=FG, font=FONT, anchor="w")
        self.detail_lbl.pack(fill="x", pady=(12, 0))
        self.threat_lbl = tk.Label(col, text="", bg=BG, fg=DANGER, font=FONT_B, anchor="w")
        self.threat_lbl.pack(fill="x", pady=(2, 0))
        self.speed_lbl = self.detail_lbl  # one line of progress detail is enough
        self.btn_stop = ttk.Button(col, text=T("Stop"), command=self.stop)
        self.btn_stop.pack(anchor="w", pady=(22, 0))

    # ---- results ----
    def _build_results(self):
        r = self.resv = tk.Frame(self.main, bg=BG)
        # headline
        hd = tk.Frame(r, bg=BG)
        hd.pack(fill="x", padx=24, pady=(18, 16))
        self.head_icon = tk.Canvas(hd, width=44, height=44, bg=BG, highlightthickness=0)
        self.head_icon.pack(side="left", padx=(0, 14))
        tx = tk.Frame(hd, bg=BG)
        tx.pack(side="left")
        self.head_title = tk.Label(tx, text="", bg=BG, fg=HEAD, font=F_H1, anchor="w")
        self.head_title.pack(anchor="w")
        self.head_sub = tk.Label(tx, text="", bg=BG, fg=MUTED, font=FONT, anchor="w")
        self.head_sub.pack(anchor="w")
        self.head_diff = self._link(tx, "", self.history_window, font=F_SM)
        self.head_diff.pack(anchor="w", pady=(2, 0))
        ha = tk.Frame(hd, bg=BG)
        ha.pack(side="right")
        ttk.Button(ha, text=T("New scan"), command=self.new_scan).pack(side="right")
        self.btn_qall = ttk.Button(ha, text=T("Quarantine threats"), style="Danger.TButton",
                                   command=self.quarantine_all_threats)
        # body: list | details
        body = ttk.PanedWindow(r, orient="horizontal")
        body.pack(fill="both", expand=True, padx=24, pady=(0, 8))
        left = tk.Frame(body, bg=BG)
        body.add(left, weight=2)
        sr = tk.Frame(left, bg=BG)
        sr.pack(fill="x", pady=(0, 8))
        se = ttk.Entry(sr, textvariable=self.search_var)
        se.pack(fill="x")
        self._placeholder(se, self.search_var, "Search files")
        lf = tk.Frame(left, bg=PANEL, highlightthickness=1, highlightbackground=BORDER)
        lf.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(lf, columns=("what",), show="tree", selectmode="extended", style="List.Treeview")
        self.tree.column("#0", width=260, stretch=True)
        self.tree.column("what", width=150, stretch=False, anchor="e")
        self.tree.tag_configure("group", font=FONT_B, foreground=MUTED)
        for v, c in VCOL.items():
            self.tree.tag_configure("t_" + v.replace(" ", "_"), foreground=c)
        sb = ttk.Scrollbar(lf, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True, padx=(1, 0), pady=1)
        sb.pack(side="right", fill="y")
        self.tree.bind("<<TreeviewSelect>>", lambda e: self.show_details())
        self.tree.bind("<Double-Button-1>", lambda e: self.view_report())
        self.tree.bind("<Return>", lambda e: self.view_report())
        self.tree.bind("<Button-3>", self._context)
        self.tree.bind("<Delete>", lambda e: self.quarantine_selected())
        # details
        right = tk.Frame(body, bg=PANEL, highlightthickness=1, highlightbackground=BORDER)
        body.add(right, weight=3)
        self.det = right
        dh = tk.Frame(right, bg=PANEL)
        dh.pack(fill="x", padx=20, pady=(16, 0))
        self.d_name = tk.Label(dh, text="", bg=PANEL, fg=HEAD, font=F_H2, anchor="w")
        self.d_name.pack(anchor="w")
        self.d_verdict = tk.Label(dh, text="", bg=PANEL, fg=FG, font=FONT_B, anchor="w")
        self.d_verdict.pack(anchor="w", pady=(2, 0))
        self.d_acts = tk.Frame(right, bg=PANEL)
        self.d_acts.pack(fill="x", padx=20, pady=(12, 4))
        self.btn_quar = ttk.Button(self.d_acts, text=T("Quarantine"), style="Danger.TButton",
                                   command=self.quarantine_selected)
        self.btn_rep = ttk.Button(self.d_acts, text=T("Open report"), command=self.view_report)
        self.btn_code = ttk.Button(self.d_acts, text=T("Show code"), command=self.code_window)
        mbtn = ttk.Menubutton(self.d_acts, text=T("More"))
        mm = tk.Menu(mbtn, tearoff=0, bg=PANEL, fg=FG, activebackground=SELECT, activeforeground=HEAD)
        self._fill_more_menu(mm)
        mbtn["menu"] = mm
        self.btn_more = mbtn
        self.action_btns = [self.btn_quar, self.btn_rep, self.btn_code, self.btn_more]
        tk.Frame(right, bg=BORDER, height=1).pack(fill="x", padx=20, pady=(10, 0))
        self.d_split = ttk.PanedWindow(right, orient="vertical")
        self.d_split.pack(fill="both", expand=True)
        self.txt_overview = self._text(self.d_split, bg=PANEL)
        self.d_split.add(self.txt_overview.master, weight=3)
        tech = tk.Frame(self.d_split, bg=PANEL)
        self.tech = tech
        nb = ttk.Notebook(tech)
        nb.pack(fill="both", expand=True, padx=12, pady=(0, 12))
        self.nb = nb
        ff = ttk.Frame(nb)
        self.ftree = ttk.Treeview(ff, columns=("cat", "weight"), show="tree headings")
        self.ftree.heading("#0", text=T("Finding"))
        self.ftree.heading("cat", text=T("Category"))
        self.ftree.heading("weight", text=T("Weight"))
        self.ftree.column("#0", width=420, stretch=True)
        self.ftree.column("cat", width=160, stretch=False)
        self.ftree.column("weight", width=60, anchor="center", stretch=False)
        for s_, c in SCOL.items():
            self.ftree.tag_configure(s_, foreground=c)
        self.ftree.tag_configure("ev", foreground=EVC, font=MONO)
        self.ftree.tag_configure("loc", foreground=MUTED, font=MONO)
        fsb = ttk.Scrollbar(ff, orient="vertical", command=self.ftree.yview)
        self.ftree.configure(yscrollcommand=fsb.set)
        self.ftree.pack(side="left", fill="both", expand=True)
        fsb.pack(side="right", fill="y")
        nb.add(ff, text=T("Findings"))
        self.txt_ind = self._text(nb)
        nb.add(self.txt_ind.master, text=T("Network"))
        self.txt_raw = self._text(nb, mono=True)
        nb.add(self.txt_raw.master, text="JSON")
        self._toggle_tech(save=False)

    def _placeholder(self, entry, var, text):
        def show(_=None):
            if not var.get():
                entry.configure(style="Ph.TEntry")
                entry.delete(0, "end")
                entry.insert(0, text)
                entry._ph = True

        def hide(_=None):
            if getattr(entry, "_ph", False):
                entry._ph = False
                entry.delete(0, "end")
                entry.configure(style="TEntry")
        entry.bind("<FocusIn>", hide)
        entry.bind("<FocusOut>", show)
        self._ph_text = text
        show()

    def _search_text(self) -> str:
        s = self.search_var.get().strip()
        return "" if s == getattr(self, "_ph_text", None) else s.lower()

    def _toggle_tech(self, save=True):
        on = self.tech_var.get()
        panes = self.d_split.panes()
        if on and str(self.tech) not in [str(p) for p in panes]:
            self.d_split.add(self.tech, weight=4)
        elif not on and str(self.tech) in [str(p) for p in panes]:
            self.d_split.forget(self.tech)
        if save:
            self.settings["technical"] = on
            S.update(technical=on)
            sel = self.selected()
            if sel:
                self.show_details()

    def _fill_more_menu(self, m):
        for lbl, cmd in (("Open report", self.view_report), ("Open HTML report", self.html_report_selected),
                         ("Save JSON...", self.json_report_selected), (None, None),
                         ("Show in folder", self.open_folder), ("Copy SHA-256", self.copy_hash),
                         ("Look up on VirusTotal", self.virustotal), ("Check on Modrinth", self.modrinth),
                         ("Report wrong result...", self.report_problem),
                         (None, None), ("Scan again", self.rescan_selected), ("Trust this file", self.trust_selected),
                         ("Exclude this file from scans", lambda: self.exclude_selected(False)),
                         ("Exclude its folder from scans", lambda: self.exclude_selected(True)),
                         ("Quarantine", self.quarantine_selected), ("Remove from list", self.remove_selected)):
            if lbl is None:
                m.add_separator()
            else:
                m.add_command(label=T(lbl), command=cmd)

    def show_view(self, name: str):
        self.view = name
        for v in (self.home, self.scanv, self.resv):
            v.pack_forget()
        {"home": self.home, "scan": self.scanv, "results": self.resv}[name].pack(fill="both", expand=True)
        if name == "home":
            self.status_var.set(T("Ready"))
            self.refresh_tiles()

    def _text(self, parent, mono=False, bg=None):
        fr = tk.Frame(parent, bg=bg or PANEL)
        t = tk.Text(fr, bg=bg or PANEL, fg=FG, insertbackground=FG, relief="flat", wrap="word", padx=20, pady=12,
                    height=10, selectbackground=SELECT, selectforeground=HEAD, spacing1=1, spacing3=1, cursor="arrow",
                    font=MONO if mono else FONT, highlightthickness=0, borderwidth=0)
        sb = ttk.Scrollbar(fr, orient="vertical", command=t.yview)
        t.configure(yscrollcommand=sb.set)
        t.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        t.tag_configure("h1", font=("Segoe UI Semibold", 16), foreground=HEAD, spacing3=2)
        t.tag_configure("h2", font=("Segoe UI Semibold", 10), foreground=HEAD, spacing1=16, spacing3=4)
        t.tag_configure("muted", foreground=MUTED, font=F_SM)
        t.tag_configure("body", foreground=FG, font=("Segoe UI", 10), spacing3=6)
        t.tag_configure("bullet", foreground=FG, lmargin1=2, lmargin2=18, spacing1=2, spacing3=2)
        t.tag_configure("strong", foreground=HEAD, font=FONT_B)
        t.tag_configure("small", foreground=FG, font=("Consolas", 9))
        t.tag_configure("mono", font=MONO, foreground=FG)
        t.tag_configure("mmono", font=("Consolas", 9), foreground=MUTED)
        t.tag_configure("ev", font=MONO, foreground=EVC)
        for v, col in VCOL.items():
            t.tag_configure("v_" + v.replace(" ", "_"), foreground=col, font=("Segoe UI Semibold", 13))
            t.tag_configure("vl_" + v.replace(" ", "_"), foreground=col, font=("Consolas", 10, "bold"))
            t.tag_configure("pill_" + v.replace(" ", "_"), background=col, foreground=BG if DARK else "#ffffff",
                            font=("Segoe UI Semibold", 11))
        for s, col in SCOL.items():
            t.tag_configure("s_" + s, foreground=col, font=FONT_B)
        t.configure(state="disabled")
        return t

    def _enable_dnd(self):
        try:
            import tkinterdnd2  # optional dependency
            self.root.drop_target_register(tkinterdnd2.DND_FILES)
            self.root.dnd_bind("<<Drop>>", lambda e: self.start_scan(list(self.root.tk.splitlist(e.data))))
        except Exception:
            pass

    def _load_locations(self):
        self.locations = detect_locations()
        self.loc_menu.delete(0, "end")
        for label, p in self.locations:
            self.loc_menu.add_command(label=f"{label}   ({p})", command=lambda p=p: self.start_scan([p]))
        if not self.locations:
            self.loc_menu.add_command(label=T("No Minecraft folders found"), state="disabled")
            self.loc_lbl.configure(text=T("No Minecraft folders were found automatically. Choose files or a folder."))
        else:
            names = ", ".join(l for l, _ in self.locations[:5]) + (" ..." if len(self.locations) > 5 else "")
            self.loc_lbl.configure(text=f"Looks in: {names}")
        for label, p in self.locations:
            self.log("DEBUG", f"  location {label}: {p}")

    # ------------------------------------------------------------ scanning
    def pick_files(self):
        fs = filedialog.askopenfilenames(title=T("Select mods / plugins"), filetypes=[
            ("Mods, plugins, packs", "*.jar *.zip *.mrpack *.litemod *.class *.sk *.js *.disabled"), ("All files", "*.*")])
        if fs:
            self.start_scan(list(fs))

    def pick_folder(self):
        d = filedialog.askdirectory(title=T("Select a mods / plugins / instance folder"))
        if d:
            self.start_scan([d])

    def quick_scan(self):
        locs = [p for label, p in self.locations if label != "Downloads"] + \
               [p for label, p in self.locations if label == "Downloads"]
        if not locs:
            messagebox.showinfo("Quick scan", "No Minecraft folders were detected. Use 'Scan folder' instead.")
            return
        self.start_scan(locs)



    def start_scan(self, paths, silent=False, keep=False):
        if self.scanning:
            return
        if not keep:
            self.reports.clear()
        self._scan_roots = list(paths)
        self.show_view("scan")
        E.OPTIONS["deep"] = self.deep.get()
        E.OPTIONS["yara"] = self.yara.get()
        self.scanning = True
        self.cancel_flag = False
        self.btn_stop.configure(state="normal", text=T("Stop"))
        self.detail_lbl.configure(text="")
        self.file_lbl.configure(text="")
        self.pct_lbl.configure(text="")
        self.scan_started = time.perf_counter()
        self._scan_new = []
        self.scan_total = self.scan_done = self.bytes_total = self.bytes_done = self.threats_live = 0
        self.jobs_done = self.jobs_total = 0
        self.current_file = ""
        self._last_frac = 0.0
        self.phase = "collect"
        self.bar.configure(style="Big.Horizontal.TProgressbar", mode="indeterminate")
        self.bar.start(12)
        self.phase_lbl.configure(text=T("Looking for mods and plugins..."))
        self.threat_lbl.configure(text="")
        self.status_var.set("")
        use_cache = self.use_cache.get()
        self.log("INFO", f"Scan requested: {len(paths)} location(s) - deep analysis {'on' if E.OPTIONS['deep'] else 'off'}, "
                         f"YARA {'on (%d rules)' % E._YARA['count'] if E.OPTIONS['yara'] and E._YARA['rules'] else 'off'}, "
                         f"cache {'on' if use_cache else 'off'}, {os.cpu_count()} CPU cores")
        for p_ in paths[:20]:
            self.log("DEBUG", f"  location: {p_}")

        def run():
            try:
                targets = E.collect_targets(paths)
                sizes = {}
                for t_ in targets:
                    try:
                        sizes[t_] = os.path.getsize(t_)
                    except OSError:
                        sizes[t_] = 0
                self.q.put(("collected", targets, sizes, silent))
                if not targets:
                    self.q.put(("done", silent))
                    return
                for r in E.scan_many(targets, use_cache=use_cache,
                                     progress=lambda d, t, p: self.q.put(("progress", d, t, p)),
                                     job_progress=lambda d, t, p: self.q.put(("job", d, t, p)),
                                     cancel=lambda: self.cancel_flag):
                    self.q.put(("result", r))
            except Exception as e:
                self.q.put(("error", f"{type(e).__name__}: {e}"))
            self.q.put(("done", silent))

        threading.Thread(target=run, daemon=True).start()

    def github_dialog(self):
        """Ask for a GitHub project and scan its source code and latest release."""
        if self.scanning:
            return
        w = tk.Toplevel(self.root, bg=PANEL)
        w.title("Check a GitHub project")
        w.resizable(False, False)
        w.transient(self.root)
        fr = tk.Frame(w, bg=PANEL, padx=24, pady=20)
        fr.pack(fill="both")
        tk.Label(fr, text=T("Check a GitHub project"), bg=PANEL, fg=HEAD, font=("Segoe UI Semibold", 14)).pack(anchor="w")
        tk.Label(fr, text=T("Paste a link to a Java / Minecraft project. MCJarGuard downloads its source code and the jars\n"
                          "of its latest release, checks both, and tells you if the release contains code that isn't in\n"
                          "the source. Nothing is run."), bg=PANEL, fg=MUTED, font=F_SM, justify="left").pack(anchor="w",
                                                                                                    pady=(4, 12))
        var = tk.StringVar()
        try:
            clip = self.root.clipboard_get().strip()
            if "github.com/" in clip and len(clip) < 300:
                var.set(clip)
        except tk.TclError:
            pass
        ent = ttk.Entry(fr, textvariable=var, width=64)
        ent.pack(fill="x")
        ent.focus_set()
        rel = tk.BooleanVar(value=True)
        ttk.Checkbutton(fr, text=T("Also check the jars of the latest release"), variable=rel).pack(anchor="w", pady=(10, 0))
        err = tk.Label(fr, text="", bg=PANEL, fg=DANGER, font=F_SM, justify="left", wraplength=480)
        err.pack(anchor="w", pady=(6, 0))
        bar = tk.Frame(fr, bg=PANEL)
        bar.pack(fill="x", pady=(14, 0))

        def go(*_a):
            from . import github
            spec = var.get().strip()
            try:
                github.parse_repo(spec)
            except github.GitHubError as ex:
                err.configure(text=str(ex))
                return
            w.destroy()
            self.start_github(spec, rel.get())
        ttk.Button(bar, text=T("Check project"), style="Accent.TButton", command=go).pack(side="right")
        ttk.Button(bar, text=T("Cancel"), command=w.destroy).pack(side="right", padx=8)
        w.bind("<Return>", go)
        w.bind("<Escape>", lambda e: w.destroy())

    def start_github(self, spec: str, releases: bool = True):
        if self.scanning:
            return
        self.reports.clear()
        self._scan_roots = [spec]
        self.show_view("scan")
        E.OPTIONS["deep"] = self.deep.get()
        E.OPTIONS["yara"] = self.yara.get()
        self.scanning = True
        self.cancel_flag = False
        self.btn_stop.configure(state="normal", text=T("Stop"))
        for lbl in (self.detail_lbl, self.file_lbl, self.pct_lbl, self.threat_lbl):
            lbl.configure(text="")
        self.scan_started = time.perf_counter()
        self._scan_new = []
        self.scan_total = self.scan_done = self.bytes_total = self.bytes_done = self.threats_live = 0
        self.jobs_done = self.jobs_total = 0
        self.current_file = ""
        self.phase = "collect"
        self.bar.configure(style="Big.Horizontal.TProgressbar", mode="indeterminate")
        self.bar.start(12)
        self.phase_lbl.configure(text=T("Contacting GitHub..."))
        self.log("INFO", f"GitHub project check requested: {spec}")
        token = (S.load().get("github_token") or "").strip()

        def run():
            from . import github
            try:
                res = github.scan_repo(spec, token=token, releases=releases,
                                       progress=lambda m: self.q.put(("ghstatus", m)),
                                       cancel=lambda: self.cancel_flag)
                for r in res["reports"]:
                    self.q.put(("result", r))
            except github.GitHubError as ex:
                self.q.put(("error", str(ex)))
            except Exception as ex:
                self.q.put(("error", f"{type(ex).__name__}: {ex}"))
            self.q.put(("done", False))
        threading.Thread(target=run, daemon=True).start()

    def stop(self):
        self.cancel_flag = True
        self.phase_lbl.configure(text=T("Stopping..."))
        self.btn_stop.configure(state="disabled")
        self.log("WARN", "Stop requested - finishing files already in progress")

    def _poll(self):
        got_result = False
        try:
            for _ in range(500):
                msg = self.q.get_nowait()
                kind = msg[0]
                if kind == "result":
                    r = msg[1]
                    self.reports[r.path] = r
                    self._scan_new.append(r)
                    self._insert_row(r)
                    self._log_result(r)
                    got_result = True
                elif kind == "collected":
                    _, targets, sizes, silent_ = msg
                    self.sizes = sizes
                    self.scan_total = len(targets)
                    self.bytes_total = sum(sizes.values()) or 1
                    self.bar.stop()
                    self.bar.configure(mode="determinate", value=0)
                    self.phase = "scan"
                    if targets:
                        self.phase_lbl.configure(text=f"Scanning {len(targets):,} {'file' if len(targets) == 1 else 'files'}")
                        self.log("INFO", f"Found {len(targets)} scannable files ({self.bytes_total / 1048576:.1f} MB)")
                    elif not silent_:
                        self.log("WARN", "No scannable files (.jar .zip .mrpack .litemod .class .sk .js) found")
                        pass
                elif kind == "job":
                    _, d, t, p = msg
                    self.jobs_done, self.jobs_total = d, t
                    if p:
                        self.current_file = p
                    if d == 0 and t:
                        self.log("DEBUG", f"Scheduled {t} jobs (nested jars are scanned in parallel)")
                elif kind == "progress":
                    _, d, t, p = msg
                    self.scan_done = d
                    self.scan_total = t
                    self.bytes_done += self.sizes.get(p, 0)
                    self.current_file = p
                elif kind == "error":
                    self.log("ERROR", f"Scan error: {msg[1]}")
                    messagebox.showerror("Scan error", msg[1])
                elif kind == "done":
                    self._finish(msg[1])
                elif kind == "modrinth":
                    self.log("INFO", msg[1].replace("\n", " ").strip())
                    messagebox.showinfo("MCJarGuard", msg[1])
                elif kind == "online":
                    self._apply_online(msg[1])
                elif kind == "diff":
                    if hasattr(self, "head_diff") and self.view == "results":
                        self.head_diff.configure(text=msg[1])
                elif kind == "update":
                    self.update_url = msg[2]
                    self.update_lbl.configure(text=f"MCJarGuard {msg[1]} is available - download")
                    self.update_lbl.pack(side="left", padx=(16, 0))
                    self.log("INFO", f"Update available: {msg[1]} ({msg[2]})")
                elif kind == "info":
                    self.log(msg[1], msg[2])
                    if len(msg) > 3 and msg[3]:
                        self.status_var.set(msg[2])
                elif kind == "ghstatus":
                    self.phase_lbl.configure(text=msg[1])
                    self.log("INFO", msg[1])
                elif kind == "reload":
                    E.init_engine()
                elif kind == "vt":
                    r, res, err = msg[1], msg[2], msg[3]
                    if err:
                        messagebox.showerror("VirusTotal", f"Lookup failed: {err}")
                    else:
                        if res:
                            from . import online
                            online.apply(r, dict(r.online or {}, virustotal=res))
                        self.refresh_table()
                        self.show_details()
                        n = (res or {}).get("malicious", 0)
                        messagebox.showinfo("VirusTotal", f"{r.name}\n\n" + (
                            f"{n} of {res.get('total', 0)} antivirus engines detect this file." if res else
                            "VirusTotal has never seen this file (no one uploaded it yet)."))
        except queue.Empty:
            pass
        if got_result:
            self._restripe()
        if self.scanning:
            self._update_progress()
        self.root.after(60, self._poll)

    # ------------------------------------------------------------ progress
    @staticmethod
    def _fmt_t(sec: float) -> str:
        sec = int(max(0, sec))
        return f"{sec // 3600}:{sec // 60 % 60:02d}:{sec % 60:02d}" if sec >= 3600 else f"{sec // 60}:{sec % 60:02d}"

    def _update_progress(self):
        el = time.perf_counter() - self.scan_started
        if self.phase == "collect":
            return
        t = max(self.scan_total, 1)
        # blend job-, file- and byte-based progress (file sizes and nesting vary wildly)
        file_frac = 0.5 * (self.scan_done / t) + 0.5 * min(1.0, self.bytes_done / max(self.bytes_total, 1))
        if self.jobs_total:
            frac = max(file_frac, 0.75 * (self.jobs_done / self.jobs_total) + 0.25 * file_frac)
        else:
            frac = file_frac
        frac = max(frac, float(getattr(self, "_last_frac", 0)))  # never move backwards
        self._last_frac = frac
        self.bar.configure(value=int(frac * 1000))
        pct = int(frac * 100)
        self.pct_lbl.configure(text=f"{pct}%")
        self.root.title(f"MCJarGuard - scanning {pct}%")
        if self.current_file:
            cf = self.current_file
            txt = cf.split("!/", 1)[1].rsplit("/", 1)[-1] + "  in  " + os.path.basename(cf.split("!/", 1)[0]) \
                if "!/" in cf else os.path.basename(cf)
            self.file_lbl.configure(text=txt[:110])
        eta = el * (1 - frac) / frac if frac > 0.02 and el > 2 else 0
        left = f"  ·  about {self._fmt_t(eta)} left" if eta else ""
        self.detail_lbl.configure(text=f"{self.scan_done:,} of {self.scan_total:,} files checked{left}")

    # ------------------------------------------------------------ logging
    def _setup_file_log(self):
        self.log_dir = os.path.join(E.data_dir(), "logs")
        os.makedirs(self.log_dir, exist_ok=True)
        self.flog = logging.getLogger("mcjarguard.gui")
        self.flog.setLevel(logging.DEBUG)
        if not self.flog.handlers:
            h = logging.handlers.RotatingFileHandler(os.path.join(self.log_dir, "mcjarguard.log"), maxBytes=2_000_000,
                                                     backupCount=5, encoding="utf-8")
            h.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(message)s"))
            self.flog.addHandler(h)

    _LV_RANK = {"DEBUG": 0, "INFO": 1, "OK": 1, "WARN": 2, "ERROR": 3, "THREAT": 4}
    _LV_MIN = {"Everything": 0, "Info +": 1, "Warnings +": 2, "Threats only": 4}

    def log(self, level: str, msg: str):
        ts = time.strftime("%H:%M:%S")
        self.log_records.append((ts, level, msg))
        if len(self.log_records) > 50000:
            del self.log_records[:10000]
            self._render_log()
        pyl = {"DEBUG": logging.DEBUG, "INFO": logging.INFO, "OK": logging.INFO, "WARN": logging.WARNING,
               "ERROR": logging.ERROR, "THREAT": logging.CRITICAL}[level]
        self.flog.log(pyl, f"[{level}] {msg}")
        if self._log_visible(level, msg):
            self._append_log(ts, level, msg)

    def _log_visible(self, level, msg) -> bool:
        if self._LV_RANK[level] < self._LV_MIN.get(self.log_level.get(), 1):
            return False
        q = self.log_search.get().strip().lower()
        return not q or q in msg.lower()

    def _append_log(self, ts, level, msg):
        if not self._log_open():
            return
        t = self.logtxt
        t.configure(state="normal")
        t.insert("end", ts + " ", "ts")
        tags = (level, "THREATBG") if level == "THREAT" else (level,)
        t.insert("end", f"{level:<6} {msg}\n", tags)
        # keep the widget light
        if int(t.index("end-1c").split(".")[0]) > 20000:
            t.delete("1.0", "5000.0")
        t.configure(state="disabled")
        if self.autoscroll.get():
            t.see("end")

    def _render_log(self):
        if not self._log_open():
            return
        t = self.logtxt
        t.configure(state="normal")
        t.delete("1.0", "end")
        t.configure(state="disabled")
        for ts, lv, msg in self.log_records[-20000:]:
            if self._log_visible(lv, msg):
                self._append_log(ts, lv, msg)

    def _log_result(self, r):
        rank = E.VERDICT_RANK[r.verdict]
        lvl = "THREAT" if rank >= E.VERDICT_RANK["LIKELY MALICIOUS"] else "WARN" if rank >= E.VERDICT_RANK["SUSPICIOUS"] \
            else "INFO" if r.verdict == "LOW RISK" else "OK"
        extra = f" [{', '.join(r.threats)}]" if r.threats else ""
        fams = f" families: {', '.join(r.families)}" if r.families else ""
        src = "cached" if r.cached else f"{r.duration:.2f}s"
        self.log(lvl, f"{r.verdict:<16} {r.score:3}  {r.name}{extra}  ({src}, {r.stats.get('classes', 0)} classes)"
                      f"{fams}")
        if rank >= E.VERDICT_RANK["SUSPICIOUS"]:
            self.log("DEBUG" if rank < E.VERDICT_RANK["LIKELY MALICIOUS"] else "WARN", f"    {r.summary}")
            for f in r.findings[:5]:
                ev = f"  ::  {f.evidence[0][:120]}" if f.evidence else ""
                self.log("DEBUG", f"    [{f.severity}] {f.description}{ev}")
            for ch in r.children:
                if E.VERDICT_RANK[ch["verdict"]] >= E.VERDICT_RANK["SUSPICIOUS"]:
                    self.log(lvl, f"    nested {ch['entry']} -> {ch['verdict']} {', '.join(ch['threats'])}")
            self.log("DEBUG", f"    {r.path}")
        if rank >= E.VERDICT_RANK["LIKELY MALICIOUS"]:
            self.threats_live += 1
            self.bar.configure(style="Threat.Horizontal.TProgressbar")
            self.threat_lbl.configure(text=f"{self.threats_live} {'threat' if self.threats_live == 1 else 'threats'} "
                                           "found so far")
        for e in r.errors[:5]:
            self.log("WARN", f"    {r.name}: {e}")

    def clear_log(self):
        self.log_records.clear()
        self._render_log()

    def save_log(self):
        p = filedialog.asksaveasfilename(defaultextension=".log", initialfile="mcjarguard.log",
                                         filetypes=[("Log", "*.log *.txt")])
        if p:
            with open(p, "w", encoding="utf-8") as f:
                for ts, lv, msg in self.log_records:
                    f.write(f"{ts} {lv:<6} {msg}\n")
            self.log("INFO", f"Log saved to {p}")

    def open_log_dir(self):
        if sys.platform == "win32":
            os.startfile(self.log_dir)  # noqa
        else:
            subprocess.Popen(["xdg-open" if sys.platform != "darwin" else "open", self.log_dir])

    def _finish(self, silent):
        self.scanning = False
        dt = time.perf_counter() - self.scan_started
        self.last_duration = dt
        new = self._scan_new
        bad = [r for r in new if E.VERDICT_RANK[r.verdict] >= E.VERDICT_RANK["LIKELY MALICIOUS"]]
        sus = [r for r in new if r.verdict == "SUSPICIOUS"]
        self.bar.stop()
        self.phase = "idle"
        stopped = self.cancel_flag
        self.root.title(f"MCJarGuard {VERSION}")
        lc = {}
        for r in new:
            lc[r.verdict] = lc.get(r.verdict, 0) + 1
        self.log("THREAT" if bad else "WARN" if sus else "OK",
                 f"Scan {'stopped' if stopped else 'finished'}: {len(new)} files in {dt:.1f}s - " +
                 ", ".join(f"{v}: {lc[v]}" for v in reversed(E.VERDICTS) if v in lc))
        self.status_var.set(("Scan stopped before the end - results are partial" if stopped else "")
                            + (f"{sum(1 for r in new if r.cached)} results reused from an earlier scan (Tools > Clear cache "
                               "to rescan)" if any(r.cached for r in new) and not stopped else ""))
        if not self.reports:
            self.show_view("home")
            if not silent:
                self.status_var.set(T("No mods, plugins or packs (.jar .zip .mrpack ...) were found there."))
            return
        self.refresh_table()
        self.show_view("results")
        self._autoselect(new)
        if bad and silent:
            self.root.bell()
        self.head_diff.configure(text="")
        if not stopped and new:
            self._post_scan(list(new), list(getattr(self, "_scan_roots", [])), dt)

    # ------------------------------------------------------------- table
    def _row_visible(self, r: E.FileReport) -> bool:
        s = self._search_text()
        if s and s not in (r.name + " " + r.path + " " + " ".join(r.threats) + " " + r.sha256 + " "
                           + str(r.metadata.get("name", ""))).lower():
            return False
        return True

    def _insert_row(self, r: E.FileReport):
        pass  # the list is built when the scan finishes (the scanning screen shows live progress)

    def _restripe(self):
        pass

    def refresh_table(self):
        if not hasattr(self, "tree") or not self.tree.winfo_exists():
            return
        open_state = {g: self.tree.item(g, "open") for g in ("g_bad", "g_low", "g_clean") if self.tree.exists(g)}
        sel = [i for i in self.tree.selection() if i in self.reports]
        self.tree.delete(*self.tree.get_children())
        rs = sorted((r for r in self.reports.values() if self._row_visible(r)),
                    key=lambda r: (-E.VERDICT_RANK[r.verdict], -r.score, r.name.lower()))
        groups = (("g_bad", "Needs attention", [r for r in rs if E.VERDICT_RANK[r.verdict] >= E.VERDICT_RANK["SUSPICIOUS"]]),
                  ("g_low", "Low risk", [r for r in rs if r.verdict == "LOW RISK"]),
                  ("g_clean", "Clean", [r for r in rs if r.verdict == "CLEAN"]))
        for gid, title, items in groups:
            if not items:
                continue
            default_open = gid == "g_bad" or len(items) <= 12 or not groups[0][2]
            self.tree.insert("", "end", iid=gid, text=f"{title}", values=(f"{len(items)}",), tags=("group",),
                             open=open_state.get(gid, default_open))
            for r in items:
                tag = "t_" + r.verdict.replace(" ", "_") if r.verdict != "CLEAN" else ""
                self.tree.insert(gid, "end", iid=r.path, text=f"  {r.name}", values=(self._what(r),),
                                 image=self.dots.get(r.verdict, self.dot_none), tags=(tag,) if tag else ())
        keep = [i for i in sel if self.tree.exists(i)]
        if keep:
            self.tree.selection_set(keep)
        self._update_tiles()



    def _update_tiles(self):
        """Headline for the results screen."""
        if not hasattr(self, "head_title"):
            return
        rs = list(self.reports.values())
        bad = [r for r in rs if E.VERDICT_RANK[r.verdict] >= E.VERDICT_RANK["LIKELY MALICIOUS"]]
        sus = [r for r in rs if r.verdict == "SUSPICIOUS"]
        c = self.head_icon
        c.delete("all")
        if bad:
            col, title = DANGER, f"{len(bad)} {'threat' if len(bad) == 1 else 'threats'} found"
        elif sus:
            col, title = WARN, f"{len(sus)} {'file needs' if len(sus) == 1 else 'files need'} a closer look"
        else:
            col, title = OK, "No threats found"
        c.create_oval(2, 2, 42, 42, fill=col, outline=col)
        ink = BG if DARK else "#ffffff"
        if bad or sus:
            c.create_line(22, 11, 22, 27, fill=ink, width=4, capstyle="round")
            c.create_oval(19.5, 31, 24.5, 36, fill=ink, outline=ink)
        else:
            c.create_line(12, 23, 19, 30, 32, 15, fill=ink, width=4, capstyle="round", joinstyle="round")
        dt = getattr(self, "last_duration", 0.0)
        n = len(rs)
        sub = f"{n:,} {'file' if n == 1 else 'files'} checked" + (f" in {dt:.1f} s" if dt else "")
        if bad and sus:
            sub += f"  ·  {len(sus)} more to review"
        if not bad and not sus:
            low = sum(1 for r in rs if r.verdict == "LOW RISK")
            sub += f"  ·  {low} with minor notes" if low else ""
        self.head_title.configure(text=title)
        self.head_sub.configure(text=sub)
        if bad and any(os.path.exists(r.path) for r in bad):
            self.btn_qall.configure(text=f"Quarantine {len(bad)} {'threat' if len(bad) == 1 else 'threats'}")
            self.btn_qall.pack(side="right", padx=(0, 8))
        else:
            self.btn_qall.pack_forget()

    def selected(self) -> list[E.FileReport]:
        return [self.reports[i] for i in self.tree.selection() if i in self.reports]

    # ------------------------------------------------------------ details
    def _set_text(self, t: tk.Text, parts):
        t.configure(state="normal")
        t.delete("1.0", "end")
        for text, tag in parts:
            t.insert("end", text, tag.replace(" ", "_"))
        t.configure(state="disabled")

    def _autoselect(self, new):
        first = next((self.tree.get_children(g)[0] for g in self.tree.get_children() if self.tree.get_children(g)), None)
        if first:
            self.tree.selection_set(first)
            self.tree.focus(first)
            self.tree.yview_moveto(0)
        else:
            self.show_summary()

    def _set_actions(self, sel):
        for b in self.action_btns:
            b.pack_forget()
        if not sel:
            return
        r = sel[0]
        if r.verdict != "CLEAN" and os.path.exists(r.path):
            self.btn_quar.configure(text="Quarantine" if len(sel) == 1 else f"Quarantine {len(sel)} files")
            self.btn_quar.pack(side="left", padx=(0, 8))
            self.btn_rep.configure(style="TButton")
        else:
            self.btn_rep.configure(style="TButton")
        self.btn_rep.pack(side="left", padx=(0, 8))
        if len(sel) == 1 and r.verdict != "CLEAN" and self._code_locs(r):
            self.btn_code.pack(side="left", padx=(0, 8))
        self.btn_more.pack(side="left")



    def show_summary(self):
        """Details panel with no file selected."""
        self._set_actions([])
        self.d_name.configure(text=T("Select a file"))
        self.d_verdict.configure(text=T("Its verdict, what it does and what to do appear here."), fg=MUTED, font=FONT)
        self._set_text(self.txt_overview, [])
        if hasattr(self, "ftree"):
            self.ftree.delete(*self.ftree.get_children())
            self._set_text(self.txt_ind, [])
            self._set_text(self.txt_raw, [])

    def show_details(self):
        sel = self.selected()
        if not sel:
            self.show_summary()
            return
        r = sel[0]
        self._set_actions(sel)
        self.d_name.configure(text=r.name if len(sel) == 1 else f"{r.name}  (+{len(sel) - 1} more selected)")
        what = ", ".join(r.threats) if r.threats else ""
        label = T({"MALICIOUS": "Malicious", "LIKELY MALICIOUS": "Likely malicious", "SUSPICIOUS": "Suspicious",
                   "LOW RISK": "Low risk", "CLEAN": "Clean"}[r.verdict])
        self.d_verdict.configure(text=f"{label}" + (f"  ·  {what}" if what else "") + f"  ·  risk {r.score}/100",
                                 fg=VCOL.get(r.verdict, FG), font=FONT_B)
        self._set_text(self.txt_overview, self._plain_parts(r))
        if not self.tech_var.get():
            return
        self.ftree.delete(*self.ftree.get_children())
        for f in r.findings:
            iid = self.ftree.insert("", "end", text=f"{f.description}" + (f"   ×{f.count}" if f.count > 1 else ""),
                                    values=(CAT_LABELS.get(f.category, f.category), f"{f.weight:g}"),
                                    tags=(f.severity,), open=False)
            for ev in f.evidence:
                self.ftree.insert(iid, "end", text="evidence: " + ev, tags=("ev",))
            for loc in f.locations:
                self.ftree.insert(iid, "end", text="in: " + loc, tags=("loc",))
        ind = r.indicators or {}
        ip = []
        for key, title in (("webhooks", "Webhooks"), ("ips", "IP addresses"), ("domains", "Domains"), ("urls", "URLs")):
            vals = ind.get(key) or []
            if vals:
                ip.append((f"{title} ({len(vals)})\n", "h2"))
                for v in vals:
                    ip.append((f"{v}\n", "mono"))
        self._set_text(self.txt_ind, ip or [("No hard-coded network addresses.", "muted")])
        self._set_text(self.txt_raw, [(json.dumps(r.to_dict(), indent=2), "mono")])

    # ------------------------------------------------------------ actions
    def _context(self, e):
        iid = self.tree.identify_row(e.y)
        if iid:
            if iid not in self.tree.selection():
                self.tree.selection_set(iid)
            self.ctx_menu.tk_popup(e.x_root, e.y_root)

    def _quarantine(self, r: E.FileReport) -> bool:
        if not os.path.exists(r.path):
            return False
        try:
            stored = Q.quarantine(r.path, r.sha256, r.verdict, r.threats)
            self.log("WARN", f"Quarantined {r.name} ({r.verdict}) -> {stored}")
        except OSError as ex:
            self.log("ERROR", f"Quarantine failed for {r.path}: {ex}")
            messagebox.showerror("Quarantine failed", f"{r.name}: {ex}\n\nIs Minecraft / the server still running?")
            return False
        self.reports.pop(r.path, None)
        return True

    def quarantine_selected(self):
        sel = self.selected()
        if not sel:
            return
        if not messagebox.askyesno("Quarantine", f"Move {len(sel)} file(s) to quarantine?"):
            return
        n = sum(self._quarantine(r) for r in sel)
        self.refresh_table()
        self._update_tiles()
        self.status_var.set(f"Quarantined {n} file(s).")

    def trust_selected(self):
        sel = self.selected()
        if not sel:
            return
        if not messagebox.askyesno("Trust files", f"Add {len(sel)} file hash(es) to the allowlist? "
                                   "They will always be reported as CLEAN."):
            return
        from . import exclusions as X
        for r in sel:
            X.trust(r.sha256, r.name)
            self.log("INFO", f"Trusted (allowlisted) {r.name} sha256={r.sha256}")
        self.reload_signatures()
        self.rescan_selected()

    def exclude_selected(self, folder: bool):
        from . import exclusions as X
        sel = [r for r in self.selected() if r.path and os.path.exists(r.path.split("!/")[0])]
        if not sel:
            return
        items = sorted({os.path.dirname(r.path) if folder else r.path for r in sel})
        bad = [r for r in sel if E.VERDICT_RANK[r.verdict] >= E.VERDICT_RANK["LIKELY MALICIOUS"]]
        warn = ("\n\nWarning: MCJarGuard found malware in " + ", ".join(r.name for r in bad[:3]) +
                ". Excluding it doesn't make it safe.") if bad else ""
        if not messagebox.askyesno(T("Exclusions"), T("Scans and background protection will skip:") + "\n\n" +
                                   "\n".join(items[:8]) + warn, icon="warning" if bad else "question"):
            return
        errs = []
        for it in items:
            try:
                X.add_path(it)
                self.log("INFO", f"Excluded from scans: {it}")
            except ValueError as ex:
                errs.append(f"{it}: {ex}")
        if errs:
            messagebox.showerror(T("Exclusions"), "\n".join(errs))
        self.status_var.set(T("Excluded. Manage exclusions in Tools > Settings > Exclusions."))

    def rescan_selected(self):
        sel = [r.path for r in self.selected() if os.path.exists(r.path)]
        if sel:
            old = self.use_cache.get()
            self.use_cache.set(False)
            self.start_scan(sel, keep=True)
            self.use_cache.set(old)

    def remove_selected(self):
        for r in self.selected():
            self.reports.pop(r.path, None)
        self.refresh_table()
        self._update_tiles()

    def open_folder(self):
        sel = self.selected()
        if not sel:
            return
        p = sel[0].path
        if sys.platform == "win32":
            subprocess.Popen(["explorer", "/select,", os.path.normpath(p)])
        elif sys.platform == "darwin":
            subprocess.Popen(["open", "-R", p])
        else:
            subprocess.Popen(["xdg-open", os.path.dirname(p)])

    def copy_hash(self):
        sel = self.selected()
        if sel:
            self.root.clipboard_clear()
            self.root.clipboard_append("\n".join(r.sha256 for r in sel))
            self.status_var.set(T("SHA-256 copied."))

    def virustotal(self):
        sel = self.selected()
        key = (S.load().get("virustotal_key") or "").strip()
        if not key or len(sel) != 1:
            for r in sel[:5]:
                webbrowser.open(f"https://www.virustotal.com/gui/file/{r.sha256}")
            return
        r = sel[0]
        self.status_var.set(f"Asking VirusTotal about {r.name}...")

        def work():
            from . import online
            try:
                res = online._virustotal(r.sha256, key)
                self.q.put(("vt", r, res, None))
            except Exception as ex:
                self.q.put(("vt", r, None, ex))
        threading.Thread(target=work, daemon=True).start()

    def modrinth(self):
        sel = self.selected()
        if not sel:
            return
        r = sel[0]

        def work():
            try:
                req = urllib.request.Request(f"https://api.modrinth.com/v2/version_file/{r.sha1}?algorithm=sha1",
                                             headers={"User-Agent": f"MCJarGuard/{VERSION}"})
                with urllib.request.urlopen(req, timeout=10) as resp:
                    v = json.load(resp)
                msg = (f"{r.name}\n\nThis exact file is published on Modrinth:\n"
                       f"  project {v.get('project_id')}  version {v.get('version_number')}\n"
                       f"  https://modrinth.com/project/{v.get('project_id')}\n\n"
                       "It is the same file the author uploaded (not tampered with after download).")
            except urllib.error.HTTPError as e:
                msg = (f"{r.name}\n\nThis file is NOT known to Modrinth." if e.code == 404 else f"Modrinth error: {e}")
                if e.code == 404:
                    msg += ("\nIf you think you downloaded it from Modrinth, it may have been modified or come from "
                            "a fake re-upload site.")
            except Exception as e:
                msg = f"Could not reach Modrinth: {e}"
            self.q.put(("modrinth", msg))

        threading.Thread(target=work, daemon=True).start()

    # ------------------------------------------------------------ reports
    def _report_parts(self, r: E.FileReport) -> list:
        sev_of = {"MALICIOUS": "critical", "LIKELY MALICIOUS": "high", "SUSPICIOUS": "medium", "LOW RISK": "low"}
        p = [(r.name + "\n", "h1"), (f"  {r.verdict}  ", "pill_" + r.verdict), (f"   risk {r.score}/100", "muted")]
        if r.threats:
            p.append(("   " + ", ".join(r.threats), "v_MALICIOUS"))
        p.append(("\n\n" + (r.summary or "") + "\n", ""))
        if r.verdict in ("MALICIOUS", "LIKELY MALICIOUS"):
            p.append(("What to do\n", "h2"))
            for t in ("Do not run Minecraft / the server with this file installed.",
                      "Quarantine or delete it (Quarantine button).",
                      "If it was ever loaded: change your Microsoft/Minecraft password, sign out of all sessions, "
                      "change Discord password, and check for unknown startup programs.",
                      "Scan the rest of your mods / plugins folder - malware often comes in groups."):
                p.append((f"  • {t}\n", ""))
        p.append(("File\n", "h2"))
        meta = [("Path", r.path), ("Size", f"{r.size:,} bytes"), ("Type", r.kind),
                ("Platform", ", ".join(r.platforms) or "-")]
        for k, v in sorted(r.metadata.items()):
            if v and k not in ("entry",):
                meta.append((k.replace("_", " ").title(), ", ".join(map(str, v)) if isinstance(v, list) else str(v)))
        meta += [("SHA-256", r.sha256), ("SHA-1", r.sha1), ("MD5", r.md5),
                 ("Scanned", f"{r.stats.get('classes', 0)} classes, {r.stats.get('entries', 0)} entries in "
                             f"{r.duration:.2f}s")]
        for k, v in meta:
            p.append((f"{k[:14]:<14}", "mmono"))
            p.append((f"  {v}\n", "mono"))
        if r.families:
            p.append(("Malware families\n", "h2"))
            for fam in r.families:
                p.append((f"  {fam}\n", "v_MALICIOUS" if not fam.startswith("Vuln.") else "v_SUSPICIOUS"))
                info = (r.family_info or {}).get(fam)
                if info:
                    p.append((f"    {info}\n", "muted"))
        if r.category_scores:
            p.append(("Behaviour profile\n", "h2"))
            for c, v in r.category_scores.items():
                p.append((f"{CAT_LABELS.get(c, c):<32}", "mmono"))
                p.append((f"{'█' * max(1, min(40, int(v / 2.5)))} {v:g}\n", "mono"))
        p.append((f"All findings ({len(r.findings)})\n", "h2"))
        if not r.findings:
            p.append(("  none\n", "muted"))
        for f in r.findings:
            p.append((f"[{f.severity.upper()}] ", "s_" + f.severity))
            p.append((f.description, ""))
            p.append((f"   ({CAT_LABELS.get(f.category, f.category)}, weight {f.weight:g}"
                      + (f", ×{f.count}" if f.count > 1 else "") + ")\n", "muted"))
            for ev in f.evidence:
                p.append((f"      evidence: {ev}\n", "ev"))
            for loc in f.locations:
                p.append((f"      in: {loc}\n", "mmono"))
        if r.children:
            p.append((f"Nested jars ({len(r.children)})\n", "h2"))
            for ch in sorted(r.children, key=lambda c: -E.VERDICT_RANK[c["verdict"]]):
                p.append((f"  {ch['verdict']:<17}", "s_" + sev_of.get(ch["verdict"], "info")))
                p.append((ch["entry"], "mono"))
                if ch.get("threats"):
                    p.append((f"   {', '.join(ch['threats'])}", "v_MALICIOUS"))
                p.append(("\n", ""))
        ind = r.indicators or {}
        if any(ind.get(k) for k in ("webhooks", "ips", "domains", "urls")):
            p.append(("Network indicators\n", "h2"))
            for key, title in (("webhooks", "Webhooks"), ("ips", "IP addresses"), ("domains", "Domains"),
                               ("urls", "URLs")):
                for v in ind.get(key) or []:
                    p.append((f"  {title[:-1] if title.endswith('s') else title:<12}", "mmono"))
                    p.append((f" {v}\n", "mono"))
        if r.errors:
            p.append(("Notes\n", "h2"))
            for e in r.errors:
                p.append((f"  {e}\n", "muted"))
        return p

    def view_report(self):
        sel = self.selected()
        if not sel:
            messagebox.showinfo("Report", "Select a file in the results list first.")
            return
        for r in sel[:5]:
            win = tk.Toplevel(self.root)
            win.title(f"MCJarGuard report - {r.name}")
            win.geometry("980x760")
            win.configure(bg=BG)
            bar = ttk.Frame(win, padding=(10, 8))
            bar.pack(fill="x")
            parts = self._report_parts(r)
            plain = "".join(t for t, _ in parts)

            def copy(txt=plain):
                self.root.clipboard_clear()
                self.root.clipboard_append(txt)
                self.status_var.set(T("Report copied to clipboard."))

            ttk.Button(bar, text=T("Open as HTML"), style="Accent.TButton",
                       command=lambda r=r: self._open_html([r], r.name)).pack(side="left")
            ttk.Button(bar, text=T("Save HTML..."), command=lambda r=r: self._save_one(r, "html")).pack(side="left", padx=4)
            ttk.Button(bar, text=T("Save JSON..."), command=lambda r=r: self._save_one(r, "json")).pack(side="left")
            ttk.Button(bar, text=T("Copy text"), command=copy).pack(side="left", padx=4)
            ttk.Button(bar, text=T("Show in folder"), command=lambda r=r: self._reveal(r.path)).pack(side="left")
            ttk.Button(bar, text="VirusTotal",
                       command=lambda r=r: webbrowser.open(f"https://www.virustotal.com/gui/file/{r.sha256}")
                       ).pack(side="left", padx=4)
            ttk.Button(bar, text=T("Close"), command=win.destroy).pack(side="right")
            if r.verdict != "CLEAN" and os.path.exists(r.path):
                def quar(r=r, w=win):
                    if messagebox.askyesno("Quarantine", f"Move {r.name} to quarantine?", parent=w):
                        if self._quarantine(r):
                            self.refresh_table()
                            self._update_tiles()
                            w.destroy()
                ttk.Button(bar, text=T("Quarantine"), style="Danger.TButton", command=quar).pack(side="right", padx=6)
            t = self._text(win)
            t.master.pack(fill="both", expand=True, padx=10, pady=(0, 10))
            self._set_text(t, parts)
            win.bind("<Escape>", lambda e, w=win: w.destroy())
            self.log("DEBUG", f"Opened report for {r.name}")

    @staticmethod
    def _code_locs(r: E.FileReport) -> list:
        from . import codeview
        if not os.path.exists(r.path):
            return []
        sub = E.FileReport.from_dict(r.to_dict())
        sub.findings = [f for f in r.findings if f.weight >= 8 or f.category == "ioc"]
        return codeview.class_locations(sub)

    def code_window(self):
        """Readable code of the flagged classes, with the lines behind each finding highlighted."""
        from . import codeview
        sel = self.selected()
        if not sel:
            return
        r = sel[0]
        locs = self._code_locs(r)
        if not locs:
            messagebox.showinfo("Show code", "There is no flagged code to show for this file.")
            return
        w = tk.Toplevel(self.root, bg=BG)
        w.title(f"Code - {r.name}")
        w.geometry("1180x760")
        top = tk.Frame(w, bg=BG)
        top.pack(fill="x", padx=16, pady=(14, 6))
        tk.Label(top, text=T("The code behind the verdict"), bg=BG, fg=HEAD, font=("Segoe UI Semibold", 14)).pack(anchor="w")
        tk.Label(top, text=T("Rebuilt from the bytecode for reading. Nothing was run. Highlighted lines are the "
                           "reasons it was flagged; decrypted strings are shown as /* = \"...\" */."),
                 bg=BG, fg=MUTED, font=F_SM, anchor="w", justify="left").pack(anchor="w", pady=(2, 0))
        bar = tk.Frame(w, bg=BG)
        bar.pack(fill="x", padx=16, pady=(4, 8))
        only = tk.BooleanVar(value=True)
        body = ttk.PanedWindow(w, orient="horizontal")
        body.pack(fill="both", expand=True, padx=16, pady=(0, 14))
        lf = tk.Frame(body, bg=PANEL)
        lb = tk.Listbox(lf, bg=PANEL, fg=FG, selectbackground=SELECT, selectforeground=HEAD, relief="flat",
                        highlightthickness=0, borderwidth=0, font=FONT, activestyle="none", exportselection=False)
        lb.pack(fill="both", expand=True, padx=6, pady=6)
        for l in locs:
            parts = l.split("!/")
            lb.insert("end", re.sub(r"\.class$", "", parts[-1].rsplit("/", 1)[-1]) +
                      (f"   ({parts[0].rsplit('/', 1)[-1]})" if len(parts) > 1 else ""))
        cf = tk.Frame(body, bg=PANEL)
        t = tk.Text(cf, bg=PANEL, fg=FG, relief="flat", wrap="none", font=("Consolas", 10), padx=14, pady=10,
                    insertbackground=FG, selectbackground=SELECT, highlightthickness=0, borderwidth=0)
        ys = ttk.Scrollbar(cf, orient="vertical", command=t.yview)
        xs = ttk.Scrollbar(cf, orient="horizontal", command=t.xview)
        t.configure(yscrollcommand=ys.set, xscrollcommand=xs.set)
        ys.pack(side="right", fill="y")
        xs.pack(side="bottom", fill="x")
        t.pack(fill="both", expand=True)
        t.tag_configure("hot", background="#3a1620" if DARK else "#ffe4e8", foreground=HEAD)
        t.tag_configure("note", foreground=DANGER, font=("Segoe UI Semibold", 9))
        t.tag_configure("comment", foreground=MUTED)
        t.tag_configure("head", foreground=ACCENT)
        if len(locs) > 1:
            body.add(lf, weight=1)
        body.add(cf, weight=5)
        cache: dict = {}

        def show(*_a):
            i = lb.curselection()[0] if lb.curselection() else 0
            loc = locs[i]
            if loc not in cache:
                try:
                    data = codeview.load_class(r.path, loc)
                    cache[loc] = (codeview.render_any(data, r.findings, loc),
                                  codeview.snippets(data, r.findings, loc, limit=400))
                except (OSError, KeyError, ValueError, zipfile.BadZipFile) as ex:
                    cache[loc] = ([(f"// Could not open {loc}: {ex}", "comment", "")],) * 2
            rows = cache[loc][1 if only.get() else 0] or cache[loc][0]
            t.configure(state="normal")
            t.delete("1.0", "end")
            first = None
            for text_, kind, note in rows:
                start = t.index("end-1c")
                t.insert("end", text_, kind or "")
                if kind == "hot":
                    first = first or start
                    t.insert("end", "    \u2190 " + note, "note")
                t.insert("end", "\n")
            t.configure(state="disabled")
            if first:
                t.see(first)

        def copy():
            self.root.clipboard_clear()
            self.root.clipboard_append(t.get("1.0", "end-1c"))
            self.status_var.set(T("Code copied to clipboard."))

        ttk.Checkbutton(bar, text=T("Only flagged parts"), variable=only, command=show).pack(side="left")
        ttk.Button(bar, text=T("Copy"), command=copy).pack(side="left", padx=8)
        ttk.Button(bar, text=T("Close"), command=w.destroy).pack(side="right")
        lb.bind("<<ListboxSelect>>", show)
        lb.selection_set(0)
        show()
        w.bind("<Escape>", lambda e: w.destroy())

    def _reveal(self, p):
        if not os.path.exists(p):
            messagebox.showinfo("MCJarGuard", "The file no longer exists (quarantined or deleted).")
            return
        if sys.platform == "win32":
            subprocess.Popen(["explorer", "/select,", os.path.normpath(p)])
        elif sys.platform == "darwin":
            subprocess.Popen(["open", "-R", p])
        else:
            subprocess.Popen(["xdg-open", os.path.dirname(p)])

    def _open_html(self, rs, label=T("results")):
        d = os.path.join(E.data_dir(), "reports")
        os.makedirs(d, exist_ok=True)
        safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in label)[:60]
        p = os.path.join(d, f"mcjarguard-{safe}-{time.strftime('%Y%m%d-%H%M%S')}.html")
        REP.to_html(rs, p)
        webbrowser.open("file:///" + p.replace("\\", "/"))
        self.log("INFO", f"HTML report ({len(rs)} file(s)) -> {p}")
        self.status_var.set(f"Report opened: {p}")

    def _save_one(self, r, kind):
        ext = "." + kind
        p = filedialog.asksaveasfilename(defaultextension=ext, initialfile=os.path.splitext(r.name)[0] + "-report" + ext,
                                         filetypes=[(kind.upper(), "*" + ext)])
        if p:
            (REP.to_html if kind == "html" else REP.to_json)([r], p)
            self.log("INFO", f"Saved {kind.upper()} report for {r.name} -> {p}")
            self.status_var.set(f"Report saved to {p}")

    def html_report_selected(self):
        sel = self.selected()
        if sel:
            self._open_html(sel, sel[0].name if len(sel) == 1 else f"{len(sel)}-files")

    def json_report_selected(self):
        sel = self.selected()
        if sel:
            self._save_one(sel[0], "json") if len(sel) == 1 else self.export("json")

    def html_report_all(self):
        if not self.reports:
            messagebox.showinfo("Report", "Nothing scanned yet.")
            return
        self._open_html(list(self.reports.values()), "all")

    def export(self, kind):
        if not self.reports:
            messagebox.showinfo("Export", "Nothing to export yet.")
            return
        ext = {"html": ".html", "json": ".json", "csv": ".csv"}[kind]
        p = filedialog.asksaveasfilename(defaultextension=ext, initialfile=f"mcjarguard-report{ext}",
                                         filetypes=[(kind.upper(), "*" + ext)])
        if not p:
            return
        rs = list(self.reports.values())
        {"html": REP.to_html, "json": REP.to_json, "csv": REP.to_csv}[kind](rs, p)
        self.status_var.set(f"Report saved to {p}")
        self.log("INFO", f"Exported {kind.upper()} report ({len(rs)} files) -> {p}")
        if kind == "html":
            webbrowser.open("file:///" + p.replace("\\", "/"))

    def clear(self):
        self.new_scan()

    def clear_cache(self):
        E.ScanCache().clear()
        self.status_var.set(T("Cache cleared."))
        self.log("INFO", "Result cache cleared")

    def edit_signatures(self):
        path = os.path.join(E.data_dir(), "signatures.json")
        E.load_user_signatures(path)
        if sys.platform == "win32":
            os.startfile(path)  # noqa
        else:
            subprocess.Popen(["xdg-open" if sys.platform != "darwin" else "open", path])
        self.status_var.set(T("Edit signatures.json, save it, then use Tools > Reload signatures."))

    def reload_signatures(self):
        E.init_engine(options={"yara": self.yara.get()})
        i = SIG.info()
        self.status_var.set(f"Signatures reloaded: {i['user_hashes']} hashes, {i['user_strings']} custom IOCs, "
                            f"{i['yara_rules']} YARA rules.")
        self.log("INFO", f"Signatures loaded: {i['named_families']} named + {i['generic_families']} behaviour families, "
                         f"{i['builtin_ioc_strings']} IOC strings, {i['user_hashes']} hashes, {i['user_strings']} custom "
                         f"IOCs, {i['yara_rules']} YARA rules ({i['yara_status']})")

    def sig_info(self):
        i = SIG.info()
        messagebox.showinfo("Signature database", "\n".join([
            f"Named malware families:   {i['named_families']}",
            f"Behaviour families:       {i['generic_families']}",
            f"Built-in IOC strings:     {i['builtin_ioc_strings']}",
            f"String rules:             {i['string_rules']}",
            f"API rules:                {i['api_rules']}",
            f"YARA rules:               {i['yara_rules']}  ({i['yara_status']})",
            f"Your IOC strings:         {i['user_strings']}",
            f"Your malware hashes:      {i['user_hashes']}",
            f"Allowlisted hashes:       {i['allowlisted']}",
            f"Signature feeds:          {i['feeds']}"]))

    def import_hashes(self):
        p = filedialog.askopenfilename(title=T("Hash list (MalwareBazaar CSV export, or one SHA-256 per line)"),
                                       filetypes=[("Hash lists", "*.csv *.txt *.tsv"), ("All files", "*.*")])
        if p:
            n = SIG.import_hashes(p)
            self.reload_signatures()
            messagebox.showinfo("Import", f"Imported {n} new malware hashes.")

    def add_feed(self):
        url = simpledialog.askstring("Signature feed", "HTTPS URL of an MCJarGuard JSON feed or a SHA-256 hash list:",
                                     parent=self.root)
        if not url:
            return

        def work():
            try:
                s_, h_ = SIG.add_feed(url.strip())
                msg = f"Feed added: +{s_} IOC strings, +{h_} hashes."
            except Exception as e:
                msg = f"Could not add feed: {e}"
            self.q.put(("modrinth", msg))
            self.root.after(0, self.reload_signatures)
        threading.Thread(target=work, daemon=True).start()

    def refresh_feeds(self):
        def work():
            msg = "\n".join(SIG.refresh_feeds()) or "No feeds configured (Tools > Add signature feed URL)."
            self.q.put(("modrinth", msg))
            self.root.after(0, self.reload_signatures)
        threading.Thread(target=work, daemon=True).start()

    def open_yara_dir(self):
        d = os.path.join(E.data_dir(), "yara")
        os.makedirs(d, exist_ok=True)
        if E._YARA["error"]:
            messagebox.showinfo("YARA", f"YARA is unavailable.\n\n{E._YARA['error']}\n\n"
                                        "Put .yar files in the folder that opens next.")
        if sys.platform == "win32":
            os.startfile(d)  # noqa
        else:
            subprocess.Popen(["xdg-open" if sys.platform != "darwin" else "open", d])

    # ------------------------------------------------------------ dialogs
    def quarantine_manager(self):
        w = tk.Toplevel(self.root, bg=BG)
        w.title("Quarantine")
        w.geometry("900x420")
        tv = ttk.Treeview(w, columns=("time", "verdict", "original"), show="headings")
        for c, t, wd in (("time", "Quarantined", 150), ("verdict", "Verdict", 180), ("original", "Original path", 520)):
            tv.heading(c, text=t)
            tv.column(c, width=wd, stretch=c == "original")
        tv.pack(fill="both", expand=True, padx=10, pady=10)

        def load():
            tv.delete(*tv.get_children())
            for i, e in enumerate(Q.load_index()):
                tv.insert("", "end", iid=str(i), values=(e["time"], e["verdict"] + (" - " + ", ".join(e["threats"]) if e["threats"] else ""), e["original"]))

        def sel_entries():
            idx = Q.load_index()
            return [idx[int(i)] for i in tv.selection() if int(i) < len(idx)]

        def restore():
            ents = sel_entries()
            if ents and messagebox.askyesno("Restore", f"Restore {len(ents)} file(s) to their original location?\n"
                                            "Only do this if you are sure they are safe.", parent=w):
                for e in ents:
                    Q.restore(e)
                load()

        def delete():
            ents = sel_entries()
            if ents and messagebox.askyesno("Delete", f"Permanently delete {len(ents)} file(s)?", parent=w):
                for e in ents:
                    Q.delete(e)
                load()

        bf = ttk.Frame(w, padding=10)
        bf.pack(fill="x")
        ttk.Button(bf, text=T("Restore"), command=restore).pack(side="left")
        ttk.Button(bf, text=T("Delete permanently"), style="Danger.TButton", command=delete).pack(side="left", padx=8)
        ttk.Button(bf, text=T("Open quarantine folder"), command=lambda: os.startfile(Q.qdir()) if sys.platform == "win32"
                   else subprocess.Popen(["xdg-open", Q.qdir()])).pack(side="right")
        load()

    def about(self):
        w = tk.Toplevel(self.root, bg=PANEL)
        w.title("About MCJarGuard")
        w.resizable(False, False)
        w.transient(self.root)
        if self.logo_big is not None:
            tk.Label(w, image=self.logo_big, bg=PANEL).pack(pady=(24, 6))
        c = tk.Canvas(w, bg=PANEL, highlightthickness=0, height=40, width=10)
        c.pack()
        a = c.create_text(0, 20, text="MC", anchor="w", fill=HEAD, font=("Segoe UI Black", 24))
        b = c.create_text(c.bbox(a)[2] - 1, 20, text="JarGuard", anchor="w", fill=ACCENT, font=("Segoe UI Black", 24))
        c.configure(width=c.bbox(b)[2] + 2)
        i = SIG.info()
        for txt, fg, fnt in ((f"Version {VERSION}", MUTED, ("Segoe UI", 9)),
                             ("Static malware scanner for Minecraft mods, plugins and modpacks", FG, FONT),
                             (f"{i['string_rules']} string rules · {i['api_rules']} API rules · "
                              f"{i['named_families'] + i['generic_families']} families · YARA {i['yara_rules']}",
                              MUTED, ("Segoe UI", 9)),
                             ("Scanned files are only read, never executed.\nThe bytecode emulator is a sandboxed "
                              "interpreter with no file, network or reflection access.", MUTED, ("Segoe UI", 9))):
            tk.Label(w, text=txt, bg=PANEL, fg=fg, font=fnt, justify="center").pack(padx=36, pady=3)
        ttk.Button(w, text=T("Close"), style="Accent.TButton", command=w.destroy).pack(pady=(14, 22))
        w.bind("<Escape>", lambda e: w.destroy())

    def help_verdicts(self):
        messagebox.showinfo("How verdicts work", (
            "MCJarGuard decompiles nothing and runs nothing: it parses the bytecode of every class (including jars "
            "nested inside jars, disguised files and Base64/byte-array hidden strings) and looks at what the code "
            "references and how those references combine.\n\n"
            "MALICIOUS - a concrete malicious combination, e.g. reads Discord/Minecraft tokens AND sends to a "
            "webhook, a chat message that secretly grants OP, a hidden remote class loader, jar infection, or a "
            "known malware signature.\n"
            "LIKELY MALICIOUS - strong behaviour but missing one piece of proof.\n"
            "SUSPICIOUS - unusual for a mod/plugin; review it before using.\n"
            "LOW RISK - capabilities that legit mods also use (HTTP, commands, ...).\n"
            "CLEAN - nothing notable.\n\n"
            "Static analysis can't prove a file is safe. When unsure, check the file on Modrinth/VirusTotal and "
            "only download from official pages."))

    def new_scan(self):
        if self.scanning:
            return
        self.reports.clear()
        self.show_view("home")

    def _log_open(self) -> bool:
        return getattr(self, "logwin", None) is not None and self.logwin.winfo_exists()

    def open_log(self):
        if self._log_open():
            self.logwin.deiconify()
            self.logwin.lift()
            return
        w = self.logwin = tk.Toplevel(self.root, bg=BG)
        w.title("MCJarGuard - activity log")
        w.geometry("1000x520")
        bar = tk.Frame(w, bg=BG)
        bar.pack(fill="x", padx=12, pady=10)
        lv = ttk.Combobox(bar, textvariable=self.log_level, state="readonly", width=12,
                          values=["Everything", "Info +", "Warnings +", "Threats only"])
        lv.pack(side="left")
        lv.bind("<<ComboboxSelected>>", lambda e: self._render_log())
        le = ttk.Entry(bar, textvariable=self.log_search, width=26)
        le.pack(side="left", padx=8)
        ttk.Checkbutton(bar, text=T("Follow"), variable=self.autoscroll).pack(side="left")
        ttk.Button(bar, text=T("Open log folder"), command=self.open_log_dir).pack(side="right")
        ttk.Button(bar, text=T("Save..."), command=self.save_log).pack(side="right", padx=6)
        ttk.Button(bar, text=T("Clear"), command=self.clear_log).pack(side="right")
        tfr = tk.Frame(w, bg=BG)
        tfr.pack(fill="both", expand=True, padx=12, pady=(0, 12))
        self.logtxt = tk.Text(tfr, bg=LOG_BG, fg=FG, insertbackground=FG, relief="flat", wrap="none",
                              font=("Consolas", 9), highlightthickness=1, highlightbackground=BORDER, padx=8, pady=4,
                              borderwidth=0)
        lsb = ttk.Scrollbar(tfr, orient="vertical", command=self.logtxt.yview)
        self.logtxt.configure(yscrollcommand=lsb.set)
        self.logtxt.pack(side="left", fill="both", expand=True)
        lsb.pack(side="right", fill="y")
        for lvl, col in (("DEBUG", MUTED), ("INFO", FG), ("OK", OK), ("WARN", WARN),
                         ("THREAT", DANGER), ("ERROR", VCOL["LIKELY MALICIOUS"])):
            self.logtxt.tag_configure(lvl, foreground=col)
        self.logtxt.tag_configure("ts", foreground=MUTED)
        self.logtxt.tag_configure("THREATBG", background="#2d1214" if DARK else "#ffebe9")
        self.logtxt.configure(state="disabled")
        if not getattr(self, "_logsearch_traced", False):
            self.log_search.trace_add("write", lambda *a: self._render_log())
            self._logsearch_traced = True
        self._render_log()
        w.bind("<Escape>", lambda e: w.destroy())

    @staticmethod
    def _what(r: E.FileReport) -> str:
        if r.threats:
            return r.threats[0]
        return {"CLEAN": "Clean", "LOW RISK": "Low risk", "SUSPICIOUS": "Suspicious"}.get(r.verdict, r.verdict.title())

    def _plain_parts(self, r: E.FileReport) -> list:
        """Plain-language summary for the details panel."""
        p = []
        if r.verdict in ("CLEAN", "LOW RISK") and not r.errors:
            cats = []
            for f in r.findings:
                lab = CAT_LABELS.get(f.category, f.category).lower()
                if lab not in cats:
                    cats.append(lab)
            txt = "No signs of malware."
            if cats:
                txt += (" It uses features that many legitimate mods also use (" + ", ".join(cats[:3]) + ")."
                        if r.verdict == "CLEAN" else
                        " It has a few capabilities worth knowing about (" + ", ".join(cats[:3]) + "), but nothing "
                        "that combines into malicious behaviour.")
            p.append((txt + "\n", "body"))
        else:
            p.append(((r.summary or "") + "\n", "body"))
        if r.verdict in ("MALICIOUS", "LIKELY MALICIOUS"):
            p.append(("What to do\n", "h2"))
            for t in ("Remove it: use Quarantine (it can be restored later).",
                      "If the game or server ever ran with it: change your Microsoft and Discord passwords and sign "
                      "out of all sessions.",
                      "Scan the rest of your mods or plugins. Malware often arrives in groups."):
                p.append((f"•  {t}\n", "bullet"))
        elif r.verdict == "SUSPICIOUS":
            p.append(("What to do\n", "h2"))
            p.append(("•  Only keep it if it comes from the official Modrinth, CurseForge or SpigotMC page.\n",
                      "bullet"))
            p.append(("•  Use More > Check on Modrinth to confirm the file is the published original.\n", "bullet"))
        if r.families:
            p.append(("Known malware type\n", "h2"))
            for fam in r.families:
                info = (r.family_info or {}).get(fam, "")
                p.append((fam + "\n", "strong"))
                if info:
                    p.append((info + "\n", "muted"))
        if r.findings and r.verdict != "CLEAN":
            p.append(("Why it was flagged\n", "h2"))
            for f in r.findings[:5]:
                p.append((f"•  {f.description}\n", "bullet"))
            if len(r.findings) > 5 and not self.tech_var.get():
                p.append((f"{len(r.findings) - 5} more in View > Technical details\n", "muted"))
        if r.children:
            bad = [c for c in r.children if E.VERDICT_RANK[c["verdict"]] >= E.VERDICT_RANK["SUSPICIOUS"]]
            p.append((f"Inside this pack: {len(r.children)} jars" + (f", {len(bad)} flagged" if bad else "") + "\n",
                      "h2"))
            for ch in sorted(bad, key=lambda c: -E.VERDICT_RANK[c["verdict"]])[:12]:
                p.append((f"•  {ch['entry'].rsplit('/', 1)[-1]}  ", "bullet"))
                p.append((", ".join(ch["threats"]) or ch["verdict"].title(), "vl_" + ch["verdict"]))
                p.append(("\n", ""))
        p.append(("File\n", "h2"))
        meta = [("Location", r.path), ("Size", f"{r.size:,} bytes"),
                ("Type", ", ".join(r.platforms) or r.kind)]
        for k in ("name", "version", "authors"):
            v = r.metadata.get(k)
            if v:
                meta.append((k.title(), ", ".join(v) if isinstance(v, list) else str(v)))
        src = (r.online or {}).get("source")
        if src:
            meta.insert(0, ("Source", f"Official {src['site']} file: {src['title']} {src.get('version', '')}".strip()))
        gh = r.metadata.get("github")
        if isinstance(gh, dict) and gh.get("full_name"):
            meta.insert(0, ("GitHub", f"{gh['full_name']}  ·  {gh.get('stars', 0)} stars  ·  created "
                                      f"{str(gh.get('created', ''))[:10]}" +
                                      (f"  ·  release {gh['release']}" if gh.get("release") else "")))
        if (r.online or {}).get("lookalike") and not src:
            meta.insert(0, ("Source", "Not an official Modrinth file (a project with this id exists there)"))
        meta.append(("SHA-256", r.sha256))
        for k, v in meta:
            p.append((f"{k:<10}", "mmono"))
            p.append((f"{v}\n", "small"))
        if r.errors:
            p.append(("Notes\n", "h2"))
            for e in r.errors[:6]:
                p.append((f"{e}\n", "muted"))
        return p

    def quarantine_all_threats(self):
        bad = [r for r in self.reports.values()
               if E.VERDICT_RANK[r.verdict] >= E.VERDICT_RANK["LIKELY MALICIOUS"] and os.path.exists(r.path)]
        if not bad:
            return
        names = "\n".join(f"  {r.name}" for r in bad[:15]) + ("\n  ..." if len(bad) > 15 else "")
        if not messagebox.askyesno("Quarantine threats",
                                   f"Move {len(bad)} file(s) to quarantine?\n\n{names}\n\nYou can restore them from "
                                   "Tools > Quarantine."):
            return
        n = sum(self._quarantine(r) for r in bad)
        self.refresh_table()
        self.status_var.set(f"Quarantined {n} file(s).")
        self.show_summary()

    # ------------------------------------------------------------ online checks / history / updates
    def _post_scan(self, reps, roots, dt):
        cfg = S.load()

        def work():
            try:
                from . import online
                st = online.enrich(reps, cfg, log=lambda lvl, m: self.q.put(("info", lvl, m)),
                                   cancel=lambda: self.cancel_flag, defer=True)
                self.q.put(("online", st))
            except Exception as ex:
                self.q.put(("info", "WARN", f"Online checks failed: {ex}"))
                self.q.put(("online", {"infos": {}}))
        if cfg.get("online_modrinth", True) or cfg.get("curseforge_key") or cfg.get("malwarebazaar_key") \
                or cfg.get("virustotal_key"):
            self.status_var.set(T("Checking files against Modrinth and malware databases..."))
            self._pending_hist = (reps, roots, dt)
            threading.Thread(target=work, daemon=True).start()
        else:
            self._save_history(reps, roots, dt)

    def _apply_online(self, st):
        from . import online
        infos = st.get("infos") or {}
        for path, info in infos.items():
            r = self.reports.get(path)
            if r is not None:
                online.apply(r, info)
        parts = []
        if st.get("verified"):
            parts.append(f"{st['verified']} verified as official Modrinth/CurseForge files")
        if st.get("known_malware"):
            parts.append(f"{st['known_malware']} known malware on MalwareBazaar")
        if st.get("vt_flagged"):
            parts.append(f"{st['vt_flagged']} detected on VirusTotal")
        self.status_var.set("Online check: " + ", ".join(parts) if parts else "")
        if parts:
            self.log("INFO", "Online check: " + ", ".join(parts))
        if infos and self.view == "results":
            sel = [i for i in self.tree.selection()]
            self.refresh_table()
            if sel:
                self.show_details()
        pend = getattr(self, "_pending_hist", None)
        if pend:
            self._pending_hist = None
            self._save_history(*pend)

    def _save_history(self, reps, roots, dt):
        def work():
            try:
                sid = HIST.save(reps, roots, dt, "app")
                if sid:
                    line = HIST.summary_line(HIST.diff(HIST.load(sid)))
                    if line:
                        self.q.put(("diff", line + "  ›"))
            except Exception as ex:
                self.q.put(("info", "DEBUG", f"history: {ex}"))
        threading.Thread(target=work, daemon=True).start()

    def _startup_checks(self):
        cfg = S.load()
        from . import updates

        def work():
            if cfg.get("auto_update_signatures", True) and updates.due(cfg, "signatures_checked"):
                try:
                    msg = updates.update_signatures()
                    self.q.put(("info", "INFO", msg))
                    self.q.put(("reload",))
                except Exception as ex:
                    self.q.put(("info", "DEBUG", f"Signature update skipped: {ex}"))
            if cfg.get("check_app_updates", True) and updates.due(cfg, "last_update_check"):
                self._check_app(manual=False)
        threading.Thread(target=work, daemon=True).start()

    def _check_app(self, manual: bool):
        from . import updates
        try:
            S.update(last_update_check=time.time())
            new = updates.check_app_update()
            if new:
                self.q.put(("update", new[0], new[1]))
            elif manual:
                self.q.put(("modrinth", f"You have the latest version (MCJarGuard {VERSION})."))
        except Exception as ex:
            if manual:
                self.q.put(("modrinth", f"Could not check for updates: {ex}"))

    def check_updates(self, manual=True):
        threading.Thread(target=self._check_app, args=(manual,), daemon=True).start()

    def update_signatures(self):
        from . import updates
        self.status_var.set(T("Downloading the latest signatures..."))

        def work():
            try:
                msg = updates.update_signatures()
                self.q.put(("reload",))
                self.q.put(("modrinth", msg))
            except Exception as ex:
                self.q.put(("modrinth", f"Signature update failed: {ex}"))
        threading.Thread(target=work, daemon=True).start()

    def history_window(self):
        w = tk.Toplevel(self.root, bg=BG)
        w.title("Scan history")
        w.geometry("980x560")
        w.transient(self.root)
        pw = ttk.PanedWindow(w, orient="horizontal")
        pw.pack(fill="both", expand=True, padx=12, pady=12)
        lf = tk.Frame(pw, bg=BG)
        pw.add(lf, weight=2)
        tv = ttk.Treeview(lf, columns=("files", "threats"), show="tree headings", selectmode="browse")
        tv.heading("#0", text=T("Scan"))
        tv.heading("files", text=T("Files"))
        tv.heading("threats", text=T("Threats"))
        tv.column("#0", width=190)
        tv.column("files", width=60, anchor="e", stretch=False)
        tv.column("threats", width=70, anchor="e", stretch=False)
        tv.pack(fill="both", expand=True)
        txt = self._text(pw, bg=PANEL)
        pw.add(txt.master, weight=3)
        scans = HIST.scans()
        if not scans:
            self._set_text(txt, [("No scans yet\n", "h1"), ("Finished scans show up here, with what changed since the "
                                                            "scan before: new mods, updated files and new threats.",
                                                            "muted")])
        for sc in scans:
            origin = {"watcher": "  (background)", "cli": "  (command line)"}.get(sc["origin"], "")
            tv.insert("", "end", iid=sc["id"], text=sc["time"] + origin, values=(sc["files"], sc["threats"] or ""))

        def show(_=None):
            sel = tv.selection()
            if not sel:
                return
            rec = HIST.load(sel[0])
            d = HIST.diff(rec)
            p = [(rec.get("time", "") + "\n", "h1"),
                 ("\n".join(rec.get("roots", [])[:6]) + ("\n..." if len(rec.get("roots", [])) > 6 else "") + "\n",
                  "muted")]
            if d["first"]:
                p.append(("\nFirst scan on record - nothing to compare with.\n", "body"))
            sections = (("worse", "Newly flagged"), ("new", "New files"), ("updated", "Changed since last time"),
                        ("removed", "Removed"), ("better", "No longer flagged"))
            for k, title in sections:
                items = d[k]
                if not items:
                    continue
                p.append((f"{title} ({len(items)})\n", "h2"))
                for e in items[:60]:
                    p.append((f"•  {e['name']}  ", "bullet"))
                    v = e["verdict"]
                    lab = ", ".join(e.get("threats") or []) or v.title()
                    if k in ("worse", "better"):
                        lab = f"{e['before'].title()} → {lab}"
                    p.append((lab, "vl_" + v.replace(" ", "_")))
                    p.append(("\n", ""))
                if len(items) > 60:
                    p.append((f"...and {len(items) - 60} more\n", "muted"))
            if not d["first"] and not any(d[k] for k, _ in sections):
                p.append(("\nNo changes since the scan before.\n", "body"))
            flagged = [e for e in rec.get("files", []) if E.VERDICT_RANK.get(e["verdict"], 0) >= E.VERDICT_RANK["SUSPICIOUS"]]
            if flagged:
                p.append((f"Flagged in this scan ({len(flagged)})\n", "h2"))
                for e in flagged[:40]:
                    p.append((f"•  {e['name']}  ", "bullet"))
                    p.append((", ".join(e.get("threats") or []) or e["verdict"].title(), "vl_" + e["verdict"].replace(" ", "_")))
                    p.append(("\n", ""))
            self._set_text(txt, p)
        tv.bind("<<TreeviewSelect>>", show)
        if scans:
            tv.selection_set(scans[0]["id"])
        w.bind("<Escape>", lambda e: w.destroy())

    # ------------------------------------------------------------ report a wrong result
    def report_problem(self):
        import urllib.parse
        sel = self.selected() if hasattr(self, "tree") and self.tree.winfo_exists() else []
        base = "https://github.com/kagian2/mcjarguard/issues/new"
        if not sel:
            webbrowser.open(base + "/choose")
            return
        r = sel[0]
        lines = [f"MCJarGuard {VERSION} (engine {E.ENGINE_VERSION})", f"File: {r.name}", f"Verdict: {r.verdict} "
                 f"({r.score}/100) {', '.join(r.threats)}".rstrip(), f"SHA-256: {r.sha256}"]
        src = (r.online or {}).get("source")
        if src:
            lines.append(f"Source: {src['site']} - {src['title']} {src.get('version', '')}")
        for f in r.findings[:15]:
            ev = f" :: {f.evidence[0][:120]}" if f.evidence else ""
            lines.append(f"- [{f.severity}] {f.description}{ev}")
        report = "\n".join(lines)[:3500]
        if r.verdict in ("CLEAN", "LOW RISK"):
            q = {"template": "missed_malware.yml", "title": f"Missed malware: {r.name}", "sha256": r.sha256,
                 "report": report}
        else:
            meta = r.metadata or {}
            proj = " ".join(str(meta.get(k) or "") for k in ("name", "version")).strip() or r.name
            q = {"template": "false_positive.yml", "title": f"False positive: {proj}", "project": proj,
                 "sha256": r.sha256, "report": report, "url": src.get("url", "") if src else ""}
        if not messagebox.askyesno("Report a wrong result",
                                   f"This opens a GitHub issue for {r.name} in your browser, filled in with the "
                                   "verdict, the findings and the file's SHA-256.\n\nThe file itself is not "
                                   "uploaded. You can edit everything before you submit it.\n\nContinue?"):
            return
        webbrowser.open(base + "?" + urllib.parse.urlencode(q))

    # ------------------------------------------------------------ settings
    def settings_dialog(self, tab: str = "Online checks"):
        from . import integrate as INT
        from . import watcher as WT
        cfg = S.load()
        w = tk.Toplevel(self.root, bg=BG)
        w.title("MCJarGuard settings")
        w.geometry("700x640")
        w.transient(self.root)
        nb = ttk.Notebook(w)
        nb.pack(fill="both", expand=True, padx=12, pady=(12, 0))
        tabs = {}

        def page(name):
            f = tk.Frame(nb, bg=PANEL)
            inner = tk.Frame(f, bg=PANEL)
            inner.pack(fill="both", expand=True, padx=20, pady=16)
            nb.add(f, text=T(name))
            tabs[name] = f
            return inner

        def note(parent, text):
            tk.Label(parent, text=text, bg=PANEL, fg=MUTED, font=F_SM, justify="left", wraplength=560,
                     anchor="w").pack(fill="x", pady=(0, 10))

        def head(parent, text):
            tk.Label(parent, text=text, bg=PANEL, fg=HEAD, font=FONT_B, anchor="w").pack(fill="x", pady=(6, 2))

        # -- online checks
        o = page("Online checks")
        note(o, T("Only file hashes are sent - never your files. Results are cached so rescans stay fast."))
        v_mr = tk.BooleanVar(value=bool(cfg.get("online_modrinth", True)))
        ttk.Checkbutton(o, text=T("Verify files against Modrinth (no account needed)"), variable=v_mr).pack(anchor="w")
        note(o, T("A match proves the jar is byte-for-byte the file its author published, not a modified re-upload."))
        keys = {}
        for k, label, link, hint in (
                ("curseforge_key", "CurseForge API key", "https://console.curseforge.com/",
                 "Verifies files against CurseForge too. Free key from the CurseForge for Studios console."),
                ("malwarebazaar_key", "MalwareBazaar Auth-Key", "https://auth.abuse.ch/",
                 "Checks unverified files against abuse.ch's database of known malware. Free key."),
                ("virustotal_key", "VirusTotal API key", "https://www.virustotal.com/gui/my-apikey",
                 "Double-checks files MCJarGuard flagged (up to 4 per scan on the free plan)."),
                ("github_token", "GitHub token (optional)", "https://github.com/settings/personal-access-tokens",
                 "Only needed if you check many GitHub projects in an hour. A token with no permissions is enough.")):
            head(o, label)
            row = tk.Frame(o, bg=PANEL)
            row.pack(fill="x")
            var = tk.StringVar(value=cfg.get(k) or "")
            ttk.Entry(row, textvariable=var, show="•", width=52).pack(side="left")
            self._link(row, "Get a key", lambda u=link: webbrowser.open(u), bg=PANEL, font=F_SM).pack(side="left",
                                                                                                   padx=10)
            note(o, hint)
            keys[k] = var

        # -- protection
        pr = page("Protection")
        head(pr, T("Background protection"))
        note(pr, T("A small tray icon checks every jar that lands in your mods, plugins and Downloads folders, and "
                 "warns you before Minecraft ever loads it."))
        v_bg = tk.BooleanVar(value=WT.is_running() or INT.autostart_enabled())
        ttk.Checkbutton(pr, text=f"Protect my mods in the background ({INT.autostart_label()})",
                        variable=v_bg).pack(anchor="w")
        v_dl = tk.BooleanVar(value=bool(cfg.get("watch_downloads", True)))
        ttk.Checkbutton(pr, text=T("Also check new downloads"), variable=v_dl).pack(anchor="w", padx=(22, 0))
        v_aq = tk.BooleanVar(value=bool(cfg.get("watch_auto_quarantine", False)))
        ttk.Checkbutton(pr, text=T("Move malware to quarantine automatically"), variable=v_aq).pack(anchor="w", padx=(22, 0))
        watched = list(cfg.get("watch_folders") or [])
        wf = tk.Frame(pr, bg=PANEL)
        wf.pack(fill="x", padx=(22, 0), pady=(4, 0))
        tk.Label(wf, text=T("Also watch these folders:"), bg=PANEL, fg=FG, font=F_SM, anchor="w").pack(fill="x")
        wl = tk.Listbox(wf, height=3, bg=BG, fg=FG, selectbackground=SELECT, relief="flat", highlightthickness=0,
                        font=F_SM, activestyle="none")
        wl.pack(side="left", fill="x", expand=True)
        for p in watched:
            wl.insert("end", p)

        def add_watch():
            d = filedialog.askdirectory(parent=w, title=T("Also watch these folders:"))
            if d and d not in watched:
                watched.append(os.path.normpath(d))
                wl.insert("end", os.path.normpath(d))

        def del_watch():
            for i in reversed(wl.curselection()):
                watched.pop(i)
                wl.delete(i)
        wb = tk.Frame(wf, bg=PANEL)
        wb.pack(side="left", padx=8, anchor="n")
        ttk.Button(wb, text=T("Add..."), command=add_watch).pack(fill="x")
        ttk.Button(wb, text=T("Remove"), command=del_watch).pack(fill="x", pady=(4, 0))
        head(pr, {"win32": "Explorer", "darwin": "Finder"}.get(sys.platform, "File manager"))
        v_ctx = tk.BooleanVar(value=INT.context_menu_installed())
        ttk.Checkbutton(pr, text=INT.menu_label(), variable=v_ctx).pack(anchor="w")
        note(pr, INT.menu_note())
        head(pr, T("Launcher"))
        note(pr, T("Make your launcher check an instance's mods every time you press Play. A dangerous mod stops the "
                 "launch, and you can quarantine it with one click."))
        ttk.Button(pr, text=T("Set up my launcher..."), command=self.launcher_dialog).pack(anchor="w")

        # -- updates
        up = page("Updates")
        v_sig = tk.BooleanVar(value=bool(cfg.get("auto_update_signatures", True)))
        ttk.Checkbutton(up, text=T("Download new malware signatures automatically (daily)"), variable=v_sig).pack(anchor="w")
        note(up, T("New detections reach you without reinstalling. Signatures can only add detections."))
        v_app = tk.BooleanVar(value=bool(cfg.get("check_app_updates", True)))
        ttk.Checkbutton(up, text=T("Tell me when a new version of MCJarGuard is out"), variable=v_app).pack(anchor="w")
        sv = cfg.get("signatures_version")
        note(up, f"Community signatures: version {sv}" if sv else "Community signatures: not downloaded yet")
        bt = tk.Frame(up, bg=PANEL)
        bt.pack(anchor="w")
        ttk.Button(bt, text=T("Update signatures now"), command=self.update_signatures).pack(side="left")
        ttk.Button(bt, text=T("Check for a new version"), command=lambda: self.check_updates(True)).pack(side="left", padx=8)

        # -- exclusions
        from . import exclusions as X
        ex = page("Exclusions")
        note(ex, T("Scans of a folder and background protection skip excluded folders, files and name patterns. "
                   "Trusted files are always reported as Clean, as long as their contents don't change. "
                   "Changes here apply right away."))
        cols = ("item", "note")
        xt = ttk.Treeview(ex, columns=cols, show="tree headings", height=8, selectmode="extended")
        xt.heading("#0", text=T("Type"))
        xt.heading("item", text=T("Folder, file, pattern or SHA-256"))
        xt.heading("note", text=T("Note"))
        xt.column("#0", width=110, stretch=False)
        xt.column("item", width=330)
        xt.column("note", width=120, stretch=False)
        xt.pack(fill="both", expand=True)
        kinds = {"Folder": T("Folder"), "File": T("File"), "Pattern": T("Pattern"), "Trusted file": T("Trusted file")}

        def fill():
            xt.delete(*xt.get_children())
            for kind, item, nt in X.summary():
                xt.insert("", "end", text=kinds.get(kind, kind), values=(item, nt))

        def x_err(f):
            try:
                f()
            except ValueError as e2:
                messagebox.showerror(T("Exclusions"), str(e2), parent=w)
            fill()

        def x_folder():
            d = filedialog.askdirectory(parent=w, title=T("Exclude a folder"))
            if d:
                x_err(lambda: X.add_path(d))

        def x_file():
            f = filedialog.askopenfilename(parent=w, title=T("Exclude a file"))
            if f:
                x_err(lambda: X.add_path(f))

        def x_pattern():
            pat = simpledialog.askstring(T("Exclude a pattern"), T("File names to skip, for example *-dev.jar or "
                                                                    "mymod-*.jar:"), parent=w)
            if pat:
                x_err(lambda: X.add_pattern(pat))

        def x_remove():
            for iid in xt.selection():
                X.remove(xt.item(iid, "values")[0])
            E.load_user_signatures()
            fill()
        xb = tk.Frame(ex, bg=PANEL)
        xb.pack(fill="x", pady=(8, 0))
        for lbl, cmd in (("Exclude a folder", x_folder), ("Exclude a file", x_file),
                         ("Exclude a pattern", x_pattern)):
            ttk.Button(xb, text=T(lbl) + "...", command=cmd).pack(side="left", padx=(0, 6))
        ttk.Button(xb, text=T("Remove"), command=x_remove).pack(side="right")
        fill()

        # -- language
        lg = page("Language")
        names = [T(n) if c == "" else n for c, n in LANGUAGES.items()]
        codes = list(LANGUAGES)
        cur = cfg.get("language") or ""
        v_lang = tk.StringVar(value=names[codes.index(cur)] if cur in codes else names[0])
        ttk.Combobox(lg, textvariable=v_lang, values=names, state="readonly", width=28).pack(anchor="w")
        note(lg, T("Changes apply the next time MCJarGuard starts."))
        note(lg, "Translations cover the app window; scan explanations stay in English for now. Help translate: "
                 "github.com/kagian2/mcjarguard/tree/main/mcjarguard/locale")

        if tab in tabs:
            nb.select(tabs[tab])

        def save():
            S.update(online_modrinth=v_mr.get(), auto_update_signatures=v_sig.get(), check_app_updates=v_app.get(),
                     language=codes[names.index(v_lang.get())] if v_lang.get() in names else "",
                     watch_downloads=v_dl.get(), watch_auto_quarantine=v_aq.get(), watch_folders=watched,
                     **{k: v.get().strip() for k, v in keys.items()})
            self.settings = S.load()
            errs = []
            try:
                if v_ctx.get() != INT.context_menu_installed():
                    INT.install_context_menu() if v_ctx.get() else INT.remove_context_menu()
            except OSError as ex:
                errs.append(f"Right-click menu: {ex}")
            try:
                INT.set_autostart(v_bg.get())
                running = WT.is_running()
                if v_bg.get() and not running:
                    INT.start_watcher()
                    self.log("INFO", "Background protection started")
                elif not v_bg.get() and running:
                    WT.stop_running()
                    self.log("INFO", "Background protection stopped")
            except OSError as ex:
                errs.append(f"Background protection: {ex}")
            if errs:
                messagebox.showerror("Settings", "\n".join(errs), parent=w)
            w.destroy()
        bar = tk.Frame(w, bg=BG)
        bar.pack(fill="x", padx=12, pady=12)
        ttk.Button(bar, text=T("Save"), style="Accent.TButton", command=save).pack(side="right")
        ttk.Button(bar, text=T("Cancel"), command=w.destroy).pack(side="right", padx=8)
        w.bind("<Escape>", lambda e: w.destroy())

    def launcher_dialog(self):
        from . import integrate as INT
        w = tk.Toplevel(self.root, bg=PANEL)
        w.title("Check mods every time you press Play")
        w.transient(self.root)
        w.resizable(False, False)
        f = tk.Frame(w, bg=PANEL)
        f.pack(fill="both", padx=24, pady=20)
        tk.Label(f, text=T("Check mods every time you press Play"), bg=PANEL, fg=HEAD, font=F_H2).pack(anchor="w")
        tk.Label(f, text=T("Paste this into your launcher's pre-launch command. If an instance contains malware, "
                         "the launch stops and MCJarGuard asks what to do."), bg=PANEL, fg=FG, font=FONT,
                 wraplength=560, justify="left").pack(anchor="w", pady=(6, 10))
        cmd = INT.prelaunch_command()
        ent = tk.Text(f, height=3, wrap="char", bg=BG, fg=HEAD, font=MONO, relief="flat", padx=8, pady=6,
                      highlightthickness=1, highlightbackground=BORDER)
        ent.insert("1.0", cmd)
        ent.configure(state="disabled")
        ent.pack(fill="x")

        def copy():
            self.root.clipboard_clear()
            self.root.clipboard_append(cmd)
            cb.configure(text=T("Copied"))
        cb = ttk.Button(f, text=T("Copy command"), style="Accent.TButton", command=copy)
        cb.pack(anchor="w", pady=(8, 12))
        for name, where in INT.LAUNCHERS:
            tk.Label(f, text=name, bg=PANEL, fg=HEAD, font=FONT_B, anchor="w").pack(fill="x", pady=(6, 0))
            tk.Label(f, text=where, bg=PANEL, fg=MUTED, font=F_SM, anchor="w", wraplength=560,
                     justify="left").pack(fill="x")
        tk.Label(f, text=T("The official Minecraft Launcher and the CurseForge app have no pre-launch hook: use "
                         "background protection instead."), bg=PANEL, fg=MUTED, font=F_SM, wraplength=560,
                 justify="left").pack(anchor="w", pady=(12, 0))
        ttk.Button(f, text=T("Close"), command=w.destroy).pack(anchor="e", pady=(14, 0))
        w.bind("<Escape>", lambda e: w.destroy())

    def _on_close(self):
        self.cancel_flag = True
        self.root.destroy()


def run(paths: list[str] | None = None):
    try:
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass
    try:
        from tkinterdnd2 import TkinterDnD
        root = TkinterDnD.Tk(className="MCJarGuard")
    except Exception:
        root = tk.Tk(className="MCJarGuard")   # className = WM_CLASS on Linux, matches StartupWMClass
    App(root, paths)
    root.mainloop()
