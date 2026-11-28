"""CustomTkinter SOC dashboard backed by the local AegisAI SQLite database."""

from __future__ import annotations

import csv
import logging
import threading
from collections import Counter
from datetime import datetime
from pathlib import Path
from tkinter import TclError, filedialog, messagebox, ttk
from typing import Any, Callable

import customtkinter as ctk
import matplotlib.dates as mdates
from matplotlib.backends.backend_pdf import PdfPages
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from matplotlib.figure import Figure

from src.storage.db_manager import DatabaseManager
from src.ml_plugins.baseline_training import (
    count_training_days,
    save_daily_snapshot,
    train_from_daily_snapshots,
)

logger = logging.getLogger(__name__)

BACKGROUND = "#0b1220"
PANEL = "#111c2f"
PANEL_LIGHT = "#17243a"
TEXT = "#e5edf8"
MUTED = "#91a4bd"
ACCENT = "#38bdf8"
SEVERITY_COLORS = {
    "Critical": "#ef4444",
    "High": "#f97316",
    "Medium": "#eab308",
    "Low": "#22c55e",
}


class AegisDashboard(ctk.CTk):
    """SOC dashboard with safe background collection and database refreshes."""

    REFRESH_MS = 5_000
    AUTO_SCAN_LIMIT = 100

    def __init__(
        self,
        database_path: str | Path = "aegis_soc.db",
        *,
        scan_callback: Callable[[str, int], None] | None = None,
    ) -> None:
        super().__init__()
        self.database = DatabaseManager(database_path)
        self.data_directory = self.database.database_path.resolve().parent / "data"
        self.snapshot_directory = self.data_directory / "baseline_history"
        self.model_path = self.data_directory / "models" / "isolation_forest.pkl"
        self._scan_callback = scan_callback
        self._events: list[dict[str, Any]] = []
        self._alerts: list[dict[str, Any]] = []
        self._visible_alert_ids: list[str] = []
        self._busy = False
        self._auto_soc_enabled = False
        self._after_id: str | None = None
        self._last_scan_time: datetime | None = None

        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")
        self.title("AegisAI-XDR | Security Operations Center")
        self.geometry("1500x960")
        self.minsize(1120, 760)
        self.configure(fg_color=BACKGROUND)
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self._configure_tree_style()
        self._build_layout()
        self._refresh_from_database()

    def _build_layout(self) -> None:
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)

        self.main_tabs = ctk.CTkTabview(self, fg_color=BACKGROUND)
        self.main_tabs.grid(row=0, column=0, sticky="nsew", padx=16, pady=(8, 16))
        self.main_tabs.add("SOC Dashboard")
        self.main_tabs.add("Phishing & URL Scanner")

        dashboard = self.main_tabs.tab("SOC Dashboard")
        dashboard.grid_columnconfigure(0, weight=1)
        dashboard.grid_rowconfigure(2, weight=1)

        header = ctk.CTkFrame(dashboard, fg_color="transparent")
        header.grid(row=0, column=0, sticky="ew", padx=24, pady=(18, 8))
        header.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(
            header,
            text="AEGIS  /  SECURITY OPERATIONS",
            font=ctk.CTkFont(size=22, weight="bold"),
            text_color=TEXT,
        ).grid(row=0, column=0, sticky="w")
        self.training_days_label = ctk.CTkLabel(
            header,
            text="Training Days: 0 / 7",
            text_color=MUTED,
            font=ctk.CTkFont(size=11, weight="bold"),
        )
        self.training_days_label.grid(row=1, column=0, sticky="w", pady=(3, 0))
        self.status_label = ctk.CTkLabel(
            header, text="●  DATABASE CONNECTED", text_color="#4ade80",
            font=ctk.CTkFont(size=12, weight="bold"),
        )
        self.status_label.grid(row=0, column=1, sticky="e")

        controls = ctk.CTkFrame(dashboard, fg_color=PANEL, corner_radius=12)
        controls.grid(row=1, column=0, sticky="ew", padx=24, pady=8)
        for column in range(4):
            controls.grid_columnconfigure(column, weight=1)
        self.live_button = ctk.CTkButton(
            controls, text="LIVE", height=44, fg_color="#16803c",
            hover_color="#11632e", font=ctk.CTkFont(size=14, weight="bold"),
            command=lambda: self._start_scan("live"),
        )
        self.live_button.grid(row=0, column=0, sticky="ew", padx=(12, 6), pady=12)
        ctk.CTkButton(
            controls, text="SIMULATE", height=44, fg_color="#d97706",
            hover_color="#b45309", font=ctk.CTkFont(size=14, weight="bold"),
            command=lambda: self._start_scan("simulate"),
        ).grid(row=0, column=1, sticky="ew", padx=6, pady=12)
        ctk.CTkButton(
            controls, text="EVALUATE", height=44, fg_color="#2563eb",
            hover_color="#1d4ed8", font=ctk.CTkFont(size=14, weight="bold"),
            command=lambda: self._start_scan("evaluate"),
        ).grid(row=0, column=2, sticky="ew", padx=6, pady=12)
        self.auto_button = ctk.CTkButton(
            controls, text="AUTO SOC  ·  OFF", height=44, fg_color="#475569",
            hover_color="#334155", font=ctk.CTkFont(size=14, weight="bold"),
            command=self._toggle_auto_soc,
        )
        self.auto_button.grid(row=0, column=3, sticky="ew", padx=(6, 12), pady=12)

        body = ctk.CTkFrame(dashboard, fg_color="transparent")
        body.grid(row=2, column=0, sticky="nsew", padx=24, pady=(8, 24))
        body.grid_columnconfigure(0, weight=1)
        body.grid_rowconfigure(2, weight=1)

        self._build_metrics(body)
        self._build_charts(body)
        self._build_alerts(body)
        self._build_phishing_scanner(self.main_tabs.tab("Phishing & URL Scanner"))

    def _build_phishing_scanner(self, parent: ctk.CTkFrame) -> None:
        parent.grid_columnconfigure(0, weight=1)
        parent.grid_rowconfigure(2, weight=1)
        ctk.CTkLabel(
            parent,
            text="PHISHING & URL SCANNER",
            text_color=TEXT,
            font=ctk.CTkFont(size=20, weight="bold"),
        ).grid(row=0, column=0, sticky="w", padx=24, pady=(24, 4))
        ctk.CTkLabel(
            parent,
            text="Scan a URL or a local .eml message with the trained Decision Tree and KNN models.",
            text_color=MUTED,
            font=ctk.CTkFont(size=12),
        ).grid(row=1, column=0, sticky="w", padx=24, pady=(0, 16))

        panel = ctk.CTkFrame(parent, fg_color=PANEL, corner_radius=12)
        panel.grid(row=2, column=0, sticky="nsew", padx=24, pady=(0, 24))
        panel.grid_columnconfigure(0, weight=1)
        panel.grid_rowconfigure(2, weight=1)

        ctk.CTkLabel(
            panel,
            text="URL or .eml file path",
            text_color=TEXT,
            font=ctk.CTkFont(size=12, weight="bold"),
        ).grid(row=0, column=0, sticky="w", padx=16, pady=(16, 6))
        input_row = ctk.CTkFrame(panel, fg_color="transparent")
        input_row.grid(row=1, column=0, sticky="ew", padx=16, pady=(0, 12))
        input_row.grid_columnconfigure(0, weight=1)
        self.phishing_input = ctk.CTkEntry(
            input_row,
            placeholder_text="https://example.test/login or C:\\path\\message.eml",
            height=38,
        )
        self.phishing_input.grid(row=0, column=0, sticky="ew", padx=(0, 8))
        ctk.CTkButton(
            input_row,
            text="Browse .eml",
            width=110,
            fg_color="#334155",
            hover_color="#475569",
            command=self._browse_eml_file,
        ).grid(row=0, column=1, padx=(0, 8))
        self.phishing_scan_button = ctk.CTkButton(
            input_row,
            text="Scan ML",
            width=110,
            fg_color="#2563eb",
            hover_color="#1d4ed8",
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self._scan_phishing_input,
        )
        self.phishing_scan_button.grid(row=0, column=2)

        self.phishing_output = ctk.CTkTextbox(
            panel,
            fg_color=BACKGROUND,
            text_color=TEXT,
            corner_radius=8,
            wrap="word",
        )
        self.phishing_output.grid(
            row=2, column=0, sticky="nsew", padx=16, pady=(0, 16)
        )
        self.phishing_output.insert(
            "end",
            "Results will appear here. The scanner uses the locally saved Week 3 model artifacts.\n",
        )
        self.phishing_output.configure(state="disabled")

    def _browse_eml_file(self) -> None:
        path = filedialog.askopenfilename(
            parent=self,
            title="Select an email message",
            filetypes=(("Email messages", "*.eml"), ("All files", "*.*")),
        )
        if path:
            self.phishing_input.delete(0, "end")
            self.phishing_input.insert(0, path)

    def _scan_phishing_input(self) -> None:
        value = self.phishing_input.get().strip().strip("\"'")
        if not value:
            messagebox.showwarning(
                "Phishing & URL Scanner",
                "Enter a URL or select an .eml file.",
                parent=self,
            )
            return
        self.phishing_scan_button.configure(state="disabled", text="Scanning...")
        self._set_phishing_output("Scanning with the local phishing models...")
        threading.Thread(
            target=self._phishing_scan_worker,
            args=(value,),
            daemon=True,
        ).start()

    def _phishing_scan_worker(self, value: str) -> None:
        try:
            from src.collectors.email_eml_collector import EmailEMLCollector
            from src.ml_plugins.phishing_dt_knn_detector import (
                DEFAULT_MODEL_DIR,
                PhishingMLDetector,
            )
            from src.normalizer.feature_extractor import PhishingFeatureExtractor

            is_eml_path = Path(value).suffix.casefold() == ".eml" and "://" not in value
            if is_eml_path:
                event = EmailEMLCollector.parse_file(value)
            else:
                url = value
                if "://" not in url and not url.casefold().startswith("www."):
                    url = f"http://{url}"
                event = {"kind": "url", "body": url, "clean_payload": url}

            detector = PhishingMLDetector.load(DEFAULT_MODEL_DIR)
            features = PhishingFeatureExtractor().extract(event)
            result = detector.predict_and_explain(features)
            self.after(0, self._phishing_scan_completed, result, None)
        except Exception as exc:
            logger.exception("Phishing GUI scan failed")
            try:
                self.after(0, self._phishing_scan_completed, None, str(exc))
            except TclError:
                logger.debug("GUI closed before phishing scan failure could be displayed")

    def _phishing_scan_completed(
        self,
        result: dict[str, Any] | None,
        error: str | None,
    ) -> None:
        self.phishing_scan_button.configure(state="normal", text="Scan ML")
        if error:
            self._set_phishing_output(
                f"Scan failed: {error}\n\nTrain the models with `python main.py --train-ml` "
                "if the Week 3 model artifacts are not available."
            )
            return
        if result is None:
            self._set_phishing_output("Scan failed without a result.")
            return

        triggered = result.get("triggered_features") or []
        feature_text = ", ".join(triggered) if triggered else "None"
        votes = result.get("knn_neighbor_votes", {})
        output = (
            f"Final Verdict: {result['verdict']}\n"
            f"DT Probability: {result['dt_prob']:.1%}\n"
            f"KNN Probability: {result['knn_prob']:.1%}\n"
            f"Ensemble Probability: {result['ensemble_prob']:.1%}\n"
            f"MITRE ATT&CK: {result['mitre_id']} - {result['mitre_technique']}\n\n"
            f"Triggered Features: {feature_text}\n"
            f"Explanation: {result['explanation']}\n\n"
            f"Decision Tree Path: {result['decision_tree_path']}\n"
            f"KNN Neighbor Votes: Legitimate {votes.get('legitimate', 0):.3f} | "
            f"Phishing {votes.get('phishing', 0):.3f}\n"
        )
        self._set_phishing_output(output)

    def _set_phishing_output(self, text: str) -> None:
        self.phishing_output.configure(state="normal")
        self.phishing_output.delete("1.0", "end")
        self.phishing_output.insert("end", text)
        self.phishing_output.configure(state="disabled")

    def _build_metrics(self, parent: ctk.CTkFrame) -> None:
        frame = ctk.CTkFrame(parent, fg_color="transparent")
        frame.grid(row=0, column=0, sticky="ew", pady=(0, 12))
        for column in range(4):
            frame.grid_columnconfigure(column, weight=1)
        self.metric_values: dict[str, ctk.CTkLabel] = {}
        cards = (
            ("health", "DEVICE HEALTH SCORE"),
            ("risk", "RISK LEVEL"),
            ("events", "TOTAL EVENTS"),
            ("false_positive", "FALSE POSITIVE RATE"),
        )
        for column, (key, title) in enumerate(cards):
            card = ctk.CTkFrame(frame, fg_color=PANEL, corner_radius=12)
            card.grid(row=0, column=column, sticky="ew", padx=(0 if column == 0 else 6, 0))
            ctk.CTkLabel(
                card, text=title, text_color=MUTED,
                font=ctk.CTkFont(size=11, weight="bold"),
            ).pack(anchor="w", padx=16, pady=(14, 4))
            value = ctk.CTkLabel(
                card, text="--", text_color=TEXT,
                font=ctk.CTkFont(size=24, weight="bold"),
            )
            value.pack(anchor="w", padx=16, pady=(0, 14))
            self.metric_values[key] = value

    def _build_charts(self, parent: ctk.CTkFrame) -> None:
        charts = ctk.CTkFrame(parent, fg_color="transparent")
        charts.grid(row=1, column=0, sticky="ew", pady=(0, 12))
        charts.grid_columnconfigure(0, weight=1)
        charts.grid_columnconfigure(1, weight=2)

        self.severity_figure = Figure(figsize=(4.2, 2.45), dpi=100, facecolor=PANEL)
        self.severity_axis = self.severity_figure.add_subplot(111)
        self.timeline_figure = Figure(figsize=(7.6, 2.45), dpi=100, facecolor=PANEL)
        self.timeline_axis = self.timeline_figure.add_subplot(111)
        self.severity_canvas = FigureCanvasTkAgg(self.severity_figure, master=charts)
        self.timeline_canvas = FigureCanvasTkAgg(self.timeline_figure, master=charts)
        self.severity_canvas.get_tk_widget().grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        self.timeline_canvas.get_tk_widget().grid(row=0, column=1, sticky="nsew", padx=(6, 0))

    def _build_alerts(self, parent: ctk.CTkFrame) -> None:
        panel = ctk.CTkFrame(parent, fg_color=PANEL, corner_radius=12)
        panel.grid(row=2, column=0, sticky="nsew")
        panel.grid_columnconfigure(0, weight=1)
        panel.grid_rowconfigure(1, weight=1)

        toolbar = ctk.CTkFrame(panel, fg_color="transparent")
        toolbar.grid(row=0, column=0, sticky="ew", padx=14, pady=(12, 8))
        toolbar.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(
            toolbar, text="ALERT TRIAGE", text_color=TEXT,
            font=ctk.CTkFont(size=15, weight="bold"),
        ).grid(row=0, column=0, sticky="w")
        self.search_entry = ctk.CTkEntry(
            toolbar, width=220, placeholder_text="Search alerts..."
        )
        self.search_entry.grid(row=0, column=1, padx=6)
        self.search_entry.bind("<KeyRelease>", lambda _event: self._render_alerts())
        self.severity_filter = ctk.CTkOptionMenu(
            toolbar,
            values=["All severities", "Critical", "High", "Medium", "Low"],
            command=lambda _value: self._render_alerts(),
            width=145,
        )
        self.severity_filter.grid(row=0, column=2, padx=6)
        ctk.CTkButton(
            toolbar, text="Export CSV", width=105, command=self._export_csv
        ).grid(row=0, column=3, padx=6)
        ctk.CTkButton(
            toolbar, text="Export PDF", width=105, command=self._export_pdf
        ).grid(row=0, column=4, padx=6)

        content = ctk.CTkFrame(panel, fg_color="transparent")
        content.grid(row=1, column=0, sticky="nsew", padx=14, pady=(0, 14))
        content.grid_columnconfigure(0, weight=3)
        content.grid_columnconfigure(1, weight=2)
        content.grid_rowconfigure(0, weight=1)

        table_frame = ctk.CTkFrame(content, fg_color=PANEL_LIGHT, corner_radius=8)
        table_frame.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        table_frame.grid_columnconfigure(0, weight=1)
        table_frame.grid_rowconfigure(0, weight=1)
        columns = ("timestamp", "source_ip", "process", "detection", "mitre")
        self.alert_table = ttk.Treeview(
            table_frame, columns=columns, show="headings", selectmode="browse"
        )
        headings = {
            "timestamp": ("Timestamp", 155),
            "source_ip": ("Source IP", 115),
            "process": ("Process", 145),
            "detection": ("Detection Name", 210),
            "mitre": ("MITRE Technique", 155),
        }
        for name, (label, width) in headings.items():
            self.alert_table.heading(name, text=label)
            self.alert_table.column(name, width=width, minwidth=80, anchor="w")
        scrollbar = ttk.Scrollbar(table_frame, orient="vertical", command=self.alert_table.yview)
        self.alert_table.configure(yscrollcommand=scrollbar.set)
        self.alert_table.grid(row=0, column=0, sticky="nsew")
        scrollbar.grid(row=0, column=1, sticky="ns")
        self.alert_table.bind("<<TreeviewSelect>>", self._show_alert_details)

        details = ctk.CTkFrame(content, fg_color=PANEL_LIGHT, corner_radius=8)
        details.grid(row=0, column=1, sticky="nsew", padx=(8, 0))
        ctk.CTkLabel(
            details, text="MITRE & RESPONSE", text_color=TEXT,
            font=ctk.CTkFont(size=13, weight="bold"),
        ).pack(anchor="w", padx=14, pady=(12, 8))
        self.detail_tactic = ctk.CTkLabel(
            details, text="Tactic: Select an alert", text_color=ACCENT,
            anchor="w", justify="left", wraplength=360,
        )
        self.detail_tactic.pack(fill="x", padx=14, pady=4)
        self.detail_mitigation = ctk.CTkLabel(
            details, text="Proposed mitigation will appear here.",
            text_color=TEXT, anchor="nw", justify="left", wraplength=360,
        )
        self.detail_mitigation.pack(fill="x", padx=14, pady=4)
        ctk.CTkButton(
            details,
            text="Simulate SOAR Response",
            fg_color="#7c3aed",
            hover_color="#6d28d9",
            command=self._simulate_soar,
        ).pack(fill="x", padx=14, pady=(8, 6))
        self.soar_log = ctk.CTkTextbox(details, height=120, fg_color=BACKGROUND)
        self.soar_log.pack(fill="both", expand=True, padx=14, pady=(4, 12))
        self.soar_log.insert("end", "SOAR simulation ready. No response actions are executed.\n")
        self.soar_log.configure(state="disabled")

    def _configure_tree_style(self) -> None:
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure(
            "Treeview",
            background=PANEL_LIGHT,
            fieldbackground=PANEL_LIGHT,
            foreground=TEXT,
            rowheight=29,
            borderwidth=0,
        )
        style.configure(
            "Treeview.Heading",
            background="#22314a",
            foreground=TEXT,
            relief="flat",
            font=("Segoe UI", 9, "bold"),
        )
        style.map(
            "Treeview",
            background=[("selected", "#164e63")],
            foreground=[("selected", "#ffffff")],
        )

    def _start_scan(self, mode: str) -> None:
        if self._busy:
            self._set_status("●  SCAN IN PROGRESS", "#fbbf24")
            return
        self._busy = True
        self._set_status(f"●  {mode.upper()} SCAN RUNNING", "#fbbf24")
        threading.Thread(target=self._scan_worker, args=(mode,), daemon=True).start()

    def _scan_worker(self, mode: str) -> None:
        try:
            evaluation = None
            if self._scan_callback is not None:
                self._scan_callback(mode, self.AUTO_SCAN_LIMIT)
            else:
                from main import collect_live, detect_alerts, load_settings
                from src.collectors.attack_simulator import build_simulated_events

                settings = load_settings()
                baseline = self.database.load_events()
                if mode == "live":
                    raw_events = collect_live(self.AUTO_SCAN_LIMIT, settings)
                else:
                    raw_events = build_simulated_events()
                events, alerts = detect_alerts(
                    raw_events,
                    settings,
                    baseline,
                    self.model_path,
                )
                self.database.save_batch(events, alerts)
                if mode == "live":
                    save_daily_snapshot(raw_events, self.snapshot_directory)
                    train_from_daily_snapshots(self.snapshot_directory, self.model_path)
                if mode == "evaluate":
                    from src.notifier.console_reporter import ConsoleReporter

                    evaluation = ConsoleReporter.evaluate(events, alerts)
            try:
                self.after(0, self._scan_completed, None, mode, evaluation)
            except TclError:
                logger.debug("GUI closed before scan completion could be displayed")
        except Exception as exc:
            logger.exception("GUI %s scan failed", mode)
            try:
                self.after(0, self._scan_completed, str(exc), mode, None)
            except TclError:
                logger.debug("GUI closed before scan failure could be displayed")

    def _scan_completed(
        self,
        error: str | None,
        mode: str,
        evaluation: dict[str, Any] | None = None,
    ) -> None:
        self._busy = False
        if error:
            self._set_status("●  SCAN FAILED", "#f87171")
            messagebox.showerror("AegisAI-XDR scan failed", error, parent=self)
            return
        self._last_scan_time = datetime.now().astimezone()
        self._refresh_from_database()
        suffix = " · AUTO SOC ACTIVE" if self._auto_soc_enabled else ""
        if evaluation is not None:
            suffix += f" · F1 {evaluation['f1']:.2f}"
        self._set_status(f"●  {mode.upper()} COMPLETE{suffix}", "#4ade80")

    def _toggle_auto_soc(self) -> None:
        self._auto_soc_enabled = not self._auto_soc_enabled
        if self._auto_soc_enabled:
            self.auto_button.configure(text="AUTO SOC  ·  ON", fg_color="#16803c")
            self._start_scan("live")
            self._schedule_auto_tick()
        else:
            self.auto_button.configure(text="AUTO SOC  ·  OFF", fg_color="#475569")
            if self._after_id:
                self.after_cancel(self._after_id)
                self._after_id = None
            self._set_status("●  AUTO SOC STOPPED", MUTED)

    def _schedule_auto_tick(self) -> None:
        if self._auto_soc_enabled:
            self._after_id = self.after(self.REFRESH_MS, self._auto_tick)

    def _auto_tick(self) -> None:
        self._after_id = None
        if not self._auto_soc_enabled:
            return
        if not self._busy:
            self._start_scan("live")
        self._schedule_auto_tick()

    def _refresh_from_database(self) -> None:
        try:
            self._events = self.database.load_events()
            self._alerts = self.database.load_alerts()
        except Exception as exc:
            logger.exception("Unable to load dashboard data")
            self._set_status("●  DATABASE ERROR", "#f87171")
            messagebox.showerror("Database error", str(exc), parent=self)
            return
        self._update_metrics()
        self._update_training_days()
        self._update_charts()
        self._render_alerts()

    def _update_training_days(self) -> None:
        days = count_training_days(self.snapshot_directory)
        self.training_days_label.configure(text=f"Training Days: {days} / 7")

    def _update_metrics(self) -> None:
        risks = [self._as_int(alert.get("risk_score")) for alert in self._alerts]
        maximum_risk = max(risks, default=5)
        health = max(0, 100 - maximum_risk)
        if maximum_risk >= 85:
            risk_level, risk_color = "CRITICAL", "#f87171"
        elif maximum_risk >= 40:
            risk_level, risk_color = "WARNING", "#fbbf24"
        else:
            risk_level, risk_color = "SAFE", "#4ade80"

        labeled = [event for event in self._events if event.get("true_label") is not None]
        actual_benign_ids = {
            str(event.get("event_id"))
            for event in labeled
            if str(event.get("true_label")).casefold() == "benign"
        }
        alerted_ids = {str(alert.get("event_id")) for alert in self._alerts}
        false_positives = len(actual_benign_ids & alerted_ids)
        false_positive_rate = false_positives / len(actual_benign_ids) if actual_benign_ids else 0.0
        health_state = "Safe" if risk_level == "SAFE" else risk_level.title()
        self.metric_values["health"].configure(text=f"{health}/100 ({health_state})")
        self.metric_values["risk"].configure(text=risk_level, text_color=risk_color)
        self.metric_values["events"].configure(text=f"{len(self._events):,}")
        self.metric_values["false_positive"].configure(text=f"{false_positive_rate:.1%}")

    def _update_charts(self) -> None:
        self.severity_axis.clear()
        self.severity_figure.subplots_adjust(left=0.03, right=0.98, top=0.84, bottom=0.02)
        self.severity_axis.set_title("Severity Distribution", color=TEXT, fontsize=11, loc="left")
        severities = Counter(str(alert.get("severity") or "Low") for alert in self._alerts)
        values = [severities.get(name, 0) for name in SEVERITY_COLORS]
        nonzero = [(name, value) for name, value in zip(SEVERITY_COLORS, values) if value]
        if nonzero:
            labels, counts = zip(*nonzero)
            wedges, _ = self.severity_axis.pie(
                counts, colors=[SEVERITY_COLORS[label] for label in labels],
                startangle=90, wedgeprops={"width": 0.38, "edgecolor": PANEL},
            )
            self.severity_axis.legend(
                wedges, [f"{label}  {count}" for label, count in nonzero],
                loc="center left", bbox_to_anchor=(0.76, 0.5),
                frameon=False, labelcolor=TEXT, fontsize=8,
            )
        else:
            self.severity_axis.text(
                0.5, 0.5, "No alert data", color=MUTED,
                ha="center", va="center", transform=self.severity_axis.transAxes,
            )
        self.severity_axis.set_facecolor(PANEL)
        self.severity_canvas.draw_idle()

        self.timeline_axis.clear()
        self.timeline_figure.subplots_adjust(left=0.09, right=0.98, top=0.84, bottom=0.23)
        self.timeline_axis.set_title("Events over Time  /  Timeline Forensic", color=TEXT, fontsize=11, loc="left")
        buckets: Counter[datetime] = Counter()
        for event in self._events:
            timestamp = self._parse_timestamp(event.get("timestamp"))
            if timestamp is not None:
                buckets[timestamp.replace(second=0, microsecond=0)] += 1
        if buckets:
            times = sorted(buckets)
            self.timeline_axis.plot(
                times, [buckets[time] for time in times],
                color=ACCENT, linewidth=1.8, marker="o", markersize=3,
            )
            self.timeline_axis.fill_between(
                times, [buckets[time] for time in times],
                color=ACCENT, alpha=0.12,
            )
            self.timeline_axis.xaxis.set_major_formatter(mdates.DateFormatter("%H:%M"))
        else:
            self.timeline_axis.text(
                0.5, 0.5, "No event timeline available", color=MUTED,
                ha="center", va="center", transform=self.timeline_axis.transAxes,
            )
        self.timeline_axis.tick_params(colors=MUTED, labelsize=8)
        self.timeline_axis.set_ylabel("Events", color=MUTED, fontsize=8)
        self.timeline_axis.grid(color="#334155", alpha=0.35)
        self.timeline_axis.set_facecolor(PANEL)
        for spine in self.timeline_axis.spines.values():
            spine.set_color("#334155")
        self.timeline_canvas.draw_idle()

    def _render_alerts(self) -> None:
        for item in self.alert_table.get_children():
            self.alert_table.delete(item)
        events_by_id = {str(event.get("event_id")): event for event in self._events}
        query = self.search_entry.get().strip().casefold()
        severity_filter = self.severity_filter.get()
        visible_ids: list[str] = []
        sorted_alerts = sorted(
            self._alerts,
            key=lambda alert: (
                self._as_int(alert.get("risk_score")),
                str(alert.get("timestamp") or ""),
            ),
            reverse=True,
        )
        for index, alert in enumerate(sorted_alerts):
            severity = str(alert.get("severity") or "Low")
            if severity_filter != "All severities" and severity != severity_filter:
                continue
            event = events_by_id.get(str(alert.get("event_id")), {})
            timestamp = str(event.get("timestamp") or alert.get("timestamp") or "-")
            source_ip = str(alert.get("src_ip") or event.get("src_ip") or event.get("dst_ip") or "-")
            process = str(event.get("process_name") or event.get("process_path") or "-")
            detection = str(alert.get("title") or alert.get("category") or "Detection")
            mitre = str(alert.get("mitre_technique") or alert.get("mitre_id") or "-")
            searchable = " ".join((timestamp, source_ip, process, detection, mitre, severity)).casefold()
            if query and query not in searchable:
                continue
            item_id = f"{alert.get('event_id', 'unknown')}:{index}"
            visible_ids.append(item_id)
            self.alert_table.insert(
                "", "end", iid=item_id,
                values=(timestamp, source_ip, process, detection, mitre),
                tags=(severity,),
            )
        for severity, color in SEVERITY_COLORS.items():
            self.alert_table.tag_configure(severity, foreground=color)
        self._visible_alert_ids = visible_ids

    def _show_alert_details(self, _event: Any = None) -> None:
        selection = self.alert_table.selection()
        if not selection:
            return
        try:
            index = self._visible_alert_ids.index(selection[0])
        except ValueError:
            return
        visible = self._filtered_sorted_alerts()
        if index >= len(visible):
            return
        alert = visible[index]
        tactic = alert.get("mitre_tactic") or alert.get("mitre_id") or "Not mapped"
        technique = alert.get("mitre_technique") or alert.get("mitre_id") or "Not mapped"
        mitigation = alert.get("soc_action") or alert.get("description") or (
            "Review the event context and follow your incident-response playbook."
        )
        self.detail_tactic.configure(text=f"Kill Chain tactic: {tactic}\nTechnique: {technique}")
        self.detail_mitigation.configure(text=f"Proposed mitigation:\n{mitigation}")

    def _filtered_sorted_alerts(self) -> list[dict[str, Any]]:
        query = self.search_entry.get().strip().casefold()
        severity_filter = self.severity_filter.get()
        events_by_id = {str(event.get("event_id")): event for event in self._events}
        alerts = sorted(
            self._alerts,
            key=lambda alert: (
                self._as_int(alert.get("risk_score")),
                str(alert.get("timestamp") or ""),
            ),
            reverse=True,
        )
        filtered = []
        for alert in alerts:
            severity = str(alert.get("severity") or "Low")
            if severity_filter != "All severities" and severity != severity_filter:
                continue
            event = events_by_id.get(str(alert.get("event_id")), {})
            text = " ".join(
                str(value or "")
                for value in (
                    event.get("timestamp"), alert.get("timestamp"), alert.get("src_ip"),
                    event.get("src_ip"), event.get("dst_ip"), event.get("process_name"),
                    event.get("process_path"), alert.get("title"), alert.get("category"),
                    alert.get("mitre_technique"), alert.get("mitre_id"), severity,
                )
            ).casefold()
            if query and query not in text:
                continue
            filtered.append(alert)
        return filtered

    def _simulate_soar(self) -> None:
        selection = self.alert_table.selection()
        if not selection:
            messagebox.showinfo("SOAR simulation", "Select an alert first.", parent=self)
            return
        values = self.alert_table.item(selection[0], "values")
        source_ip = values[1] if len(values) > 1 else "unknown IP"
        process = values[2] if len(values) > 2 else "unknown process"
        timestamp = datetime.now().astimezone().strftime("%H:%M:%S")
        simulated_actions = (
            f"[{timestamp}] SIMULATED: Isolating host for {process}...",
            f"[{timestamp}] SIMULATED: Blocking IP {source_ip}...",
            f"[{timestamp}] SIMULATED: Creating incident ticket...",
            "[SIMULATION ONLY] No host isolation, firewall change, or ticket was executed.",
        )
        self.soar_log.configure(state="normal")
        for action in simulated_actions:
            self.soar_log.insert("end", action + "\n")
        self.soar_log.see("end")
        self.soar_log.configure(state="disabled")

    def _export_csv(self) -> None:
        destination = filedialog.asksaveasfilename(
            parent=self, title="Export alerts to CSV", defaultextension=".csv",
            filetypes=[("CSV files", "*.csv")],
        )
        if not destination:
            return
        try:
            events_by_id = {str(event.get("event_id")): event for event in self._events}
            with Path(destination).open("w", encoding="utf-8", newline="") as handle:
                columns = (
                    "Timestamp", "Source IP", "Process", "Detection Name",
                    "Severity", "Risk Score", "MITRE Technique", "MITRE Tactic", "Mitigation",
                )
                writer = csv.DictWriter(handle, fieldnames=columns)
                writer.writeheader()
                for alert in self._filtered_sorted_alerts():
                    event = events_by_id.get(str(alert.get("event_id")), {})
                    writer.writerow({
                        "Timestamp": event.get("timestamp") or alert.get("timestamp") or "",
                        "Source IP": alert.get("src_ip") or event.get("src_ip") or event.get("dst_ip") or "",
                        "Process": event.get("process_name") or event.get("process_path") or "",
                        "Detection Name": alert.get("title") or alert.get("category") or "",
                        "Severity": alert.get("severity") or "",
                        "Risk Score": alert.get("risk_score") or 0,
                        "MITRE Technique": alert.get("mitre_technique") or alert.get("mitre_id") or "",
                        "MITRE Tactic": alert.get("mitre_tactic") or "",
                        "Mitigation": alert.get("soc_action") or "",
                    })
        except OSError as exc:
            logger.exception("CSV export failed")
            messagebox.showerror("CSV export failed", str(exc), parent=self)
            return
        self._set_status(f"●  CSV EXPORTED: {Path(destination).name}", "#4ade80")

    def _export_pdf(self) -> None:
        destination = filedialog.asksaveasfilename(
            parent=self, title="Export dashboard to PDF", defaultextension=".pdf",
            filetypes=[("PDF files", "*.pdf")],
        )
        if not destination:
            return
        try:
            figure = self._create_pdf_figure()
            with PdfPages(destination) as pdf:
                pdf.savefig(figure, facecolor=BACKGROUND)
            figure.clear()
        except (OSError, ValueError, RuntimeError) as exc:
            logger.exception("PDF export failed")
            messagebox.showerror("PDF export failed", str(exc), parent=self)
            return
        self._set_status(f"●  PDF EXPORTED: {Path(destination).name}", "#4ade80")

    def _create_pdf_figure(self) -> Figure:
        figure = Figure(figsize=(11.7, 8.3), facecolor=BACKGROUND)
        title_axis = figure.add_axes((0.05, 0.89, 0.9, 0.08))
        title_axis.axis("off")
        title_axis.text(
            0, 0.6, "AegisAI-XDR  |  SOC Dashboard",
            color=TEXT, fontsize=18, fontweight="bold",
        )
        title_axis.text(
            0, 0.1,
            f"Generated {datetime.now().astimezone().isoformat(timespec='seconds')}  |  "
            f"{len(self._events)} events  |  {len(self._alerts)} alerts",
            color=MUTED, fontsize=9,
        )

        severity_axis = figure.add_axes((0.06, 0.58, 0.36, 0.26), facecolor=PANEL)
        severity_counts = Counter(str(alert.get("severity") or "Low") for alert in self._alerts)
        values = [(key, severity_counts[key]) for key in SEVERITY_COLORS if severity_counts[key]]
        if values:
            labels, counts = zip(*values)
            severity_axis.pie(
                counts, labels=labels, colors=[SEVERITY_COLORS[label] for label in labels],
                autopct="%1.0f%%", textprops={"color": TEXT, "fontsize": 8},
            )
        else:
            severity_axis.text(0.5, 0.5, "No alert data", color=MUTED, ha="center")
        severity_axis.set_title("Severity Distribution", color=TEXT)

        timeline_axis = figure.add_axes((0.52, 0.58, 0.42, 0.26), facecolor=PANEL)
        buckets: Counter[datetime] = Counter()
        for event in self._events:
            timestamp = self._parse_timestamp(event.get("timestamp"))
            if timestamp is not None:
                buckets[timestamp.replace(second=0, microsecond=0)] += 1
        if buckets:
            times = sorted(buckets)
            timeline_axis.plot(times, [buckets[value] for value in times], color=ACCENT, marker="o")
            timeline_axis.xaxis.set_major_formatter(mdates.DateFormatter("%H:%M"))
            timeline_axis.tick_params(colors=MUTED, labelsize=7)
            timeline_axis.grid(color="#334155", alpha=0.4)
        else:
            timeline_axis.text(0.5, 0.5, "No event timeline", color=MUTED, ha="center")
        timeline_axis.set_title("Events over Time", color=TEXT)
        timeline_axis.set_ylabel("Events", color=MUTED)

        table_axis = figure.add_axes((0.05, 0.06, 0.9, 0.45))
        table_axis.axis("off")
        rows = []
        events_by_id = {str(event.get("event_id")): event for event in self._events}
        for alert in self._filtered_sorted_alerts()[:18]:
            event = events_by_id.get(str(alert.get("event_id")), {})
            rows.append([
                str(event.get("timestamp") or alert.get("timestamp") or "-")[:19],
                str(alert.get("src_ip") or event.get("src_ip") or "-")[:20],
                str(alert.get("title") or alert.get("category") or "-")[:34],
                str(alert.get("severity") or "-"),
                str(alert.get("mitre_technique") or alert.get("mitre_id") or "-")[:24],
            ])
        if rows:
            table = table_axis.table(
                cellText=rows,
                colLabels=["Timestamp", "Source IP", "Detection", "Severity", "MITRE"],
                cellLoc="left", colLoc="left", loc="upper left",
                colWidths=[0.2, 0.14, 0.3, 0.12, 0.24],
            )
            table.auto_set_font_size(False)
            table.set_fontsize(7)
            table.scale(1, 1.5)
            for (row, _column), cell in table.get_celld().items():
                cell.set_edgecolor("#334155")
                cell.set_facecolor("#22314a" if row == 0 else PANEL)
                cell.get_text().set_color(TEXT)
        else:
            table_axis.text(0, 0.9, "No alerts available.", color=MUTED)
        table_axis.set_title("Recent alert summary", color=TEXT, loc="left", pad=10)
        return figure

    def _set_status(self, text: str, color: str) -> None:
        self.status_label.configure(text=text, text_color=color)

    def _on_close(self) -> None:
        self._auto_soc_enabled = False
        if self._after_id:
            self.after_cancel(self._after_id)
            self._after_id = None
        self.destroy()

    @staticmethod
    def _as_int(value: Any) -> int:
        try:
            return int(value or 0)
        except (TypeError, ValueError):
            return 0

    @staticmethod
    def _parse_timestamp(value: Any) -> datetime | None:
        if not value:
            return None
        try:
            parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except ValueError:
            return None
        return parsed.astimezone() if parsed.tzinfo else parsed.astimezone()
