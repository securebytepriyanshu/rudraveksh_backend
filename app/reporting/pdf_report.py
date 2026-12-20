"""Professional PDF report (reportlab). Self-contained: build_pdf(scan, dynamic_report, user) -> bytes."""
import io
from datetime import datetime
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (Flowable, KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer,
                                Table, TableStyle)

RED, DARK, GREY = colors.HexColor("#b91c1c"), colors.HexColor("#1c1917"), colors.HexColor("#57534e")
LIGHT, LINE = colors.HexColor("#f5f5f4"), colors.HexColor("#d6d3d1")
SEV = {"critical": "#7f1d1d", "high": "#dc2626", "medium": "#d97706", "low": "#2563eb", "info": "#78716c"}
VERD = {"MALICIOUS": "#dc2626", "SUSPICIOUS": "#d97706", "SAFE": "#16a34a"}
SEV_ORDER = ["critical", "high", "medium", "low", "info"]

_ss = getSampleStyleSheet()
H1 = ParagraphStyle("H1", parent=_ss["Heading1"], fontName="Helvetica-Bold", fontSize=16, textColor=RED, spaceBefore=4, spaceAfter=8)
H2 = ParagraphStyle("H2", parent=_ss["Heading2"], fontName="Helvetica-Bold", fontSize=11.5, textColor=DARK, spaceBefore=10, spaceAfter=5)
BODY = ParagraphStyle("Body", parent=_ss["BodyText"], fontName="Helvetica", fontSize=9, leading=12.5, textColor=DARK)
CELL = ParagraphStyle("Cell", parent=BODY, fontSize=7.8, leading=10)
CELLH = ParagraphStyle("CellH", parent=CELL, fontName="Helvetica-Bold", textColor=colors.white)
NOTE = ParagraphStyle("Note", parent=BODY, fontSize=8, textColor=GREY, leading=11)
TITLE = ParagraphStyle("Title", parent=BODY, fontName="Helvetica-Bold", fontSize=26, leading=30, textColor=DARK)


def esc(value, limit: int | None = 140) -> str:
    text = "" if value is None else str(value)
    if limit and len(text) > limit:
        text = text[:limit] + "…"
    return escape(text)


def badge(severity: str) -> Paragraph:
    return Paragraph(f'<font color="{SEV.get(severity, "#78716c")}"><b>{esc(severity.upper())}</b></font>', CELL)


def table(header, rows, widths, empty="Nothing recorded."):
    if not rows:
        return Paragraph(f"<i>{esc(empty)}</i>", NOTE)
    data = [[Paragraph(esc(h), CELLH) for h in header]]
    for row in rows:
        data.append([c if isinstance(c, Paragraph) else Paragraph(esc(c), CELL) for c in row])
    t = Table(data, colWidths=[w * mm for w in widths], repeatRows=1)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), DARK), ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT]),
        ("GRID", (0, 0), (-1, -1), 0.25, LINE), ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]))
    return t


def kv(rows, widths=(48, 126)):
    data = [[Paragraph(f"<b>{esc(k)}</b>", CELL), v if isinstance(v, Paragraph) else Paragraph(esc(v, 400), CELL)] for k, v in rows]
    t = Table(data, colWidths=[w * mm for w in widths])
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (0, -1), LIGHT), ("GRID", (0, 0), (-1, -1), 0.25, LINE),
                           ("VALIGN", (0, 0), (-1, -1), "TOP"), ("TOPPADDING", (0, 0), (-1, -1), 3),
                           ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]))
    return t


class RiskBar(Flowable):
    def __init__(self, label: str, score: int, verdict: str, width=174 * mm):
        super().__init__()
        self.label, self.score, self.verdict, self.w = label, max(0, min(100, int(score))), verdict, width

    def wrap(self, *_):
        return self.w, 26

    def draw(self):
        c = self.canv
        c.setFont("Helvetica-Bold", 9)
        c.setFillColor(DARK)
        c.drawString(0, 16, f"{self.label}: {self.score}/100  ·  {self.verdict}")
        c.setFillColor(LIGHT)
        c.roundRect(0, 0, self.w, 9, 4, fill=1, stroke=0)
        c.setFillColor(colors.HexColor(VERD.get(self.verdict, "#78716c")))
        c.roundRect(0, 0, max(9, self.w * self.score / 100), 9, 4, fill=1, stroke=0)


def _fmt_date(value) -> str:
    if isinstance(value, datetime):
        return value.strftime("%d %b %Y, %H:%M UTC")
    return esc(value) if value else "-"


def _size(n) -> str:
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{int(n)} B"
        n /= 1024
    return ""


def _page(canvas, doc):
    canvas.saveState()
    canvas.setStrokeColor(RED)
    canvas.setLineWidth(1.2)
    canvas.line(18 * mm, A4[1] - 14 * mm, A4[0] - 18 * mm, A4[1] - 14 * mm)
    canvas.setFont("Helvetica-Bold", 8)
    canvas.setFillColor(RED)
    canvas.drawString(18 * mm, A4[1] - 11 * mm, "RUDRAVEKSH")
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(GREY)
    canvas.drawRightString(A4[0] - 18 * mm, A4[1] - 11 * mm, "Android Malware Analysis Report")
    canvas.drawString(18 * mm, 10 * mm, "CONFIDENTIAL · Generated by RUDRAVEKSH Android Malware Intelligence")
    canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
    canvas.restoreState()


def _cover_page(canvas, doc):
    canvas.saveState()
    canvas.setFillColor(DARK)
    canvas.rect(0, A4[1] - 62 * mm, A4[0], 62 * mm, fill=1, stroke=0)
    canvas.setFillColor(RED)
    canvas.rect(0, A4[1] - 65 * mm, A4[0], 3 * mm, fill=1, stroke=0)
    canvas.setFillColor(colors.white)
    canvas.setFont("Helvetica-Bold", 30)
    canvas.drawString(18 * mm, A4[1] - 32 * mm, "RUDRAVEKSH")
    canvas.setFont("Helvetica", 11)
    canvas.drawString(18 * mm, A4[1] - 42 * mm, "Android Malware Intelligence Platform")
    canvas.setFillColor(GREY)
    canvas.setFont("Helvetica", 8)
    canvas.drawString(18 * mm, 10 * mm, "CONFIDENTIAL · For authorised recipients only")
    canvas.restoreState()


# ───────────────────────── sections ─────────────────────────

def _combined(scan, dyn):
    s = int(scan.get("risk_score") or 0)
    if not dyn:
        return s, scan.get("verdict", "SAFE")
    d = int((dyn.get("risk") or {}).get("score") or 0)
    score = min(100, round(max(s, d) + min(s, d) * 0.25))
    verdict = "MALICIOUS" if score >= 60 else "SUSPICIOUS" if score >= 25 else "SAFE"
    order = {"SAFE": 0, "SUSPICIOUS": 1, "MALICIOUS": 2}
    worst = max([scan.get("verdict", "SAFE"), (dyn.get("risk") or {}).get("verdict", "SAFE"), verdict], key=lambda v: order.get(v, 0))
    return score, worst


def _cover(scan, dyn, user):
    score, verdict = _combined(scan, dyn)
    color = VERD.get(verdict, "#78716c")
    story = [Spacer(1, 62 * mm), Paragraph("Malware Analysis Report", TITLE), Spacer(1, 4),
             Paragraph(f"{esc(scan.get('app_name'))} · <font color='#57534e'>{esc(scan.get('package_name'))}</font>", BODY),
             Spacer(1, 14),
             Paragraph(f'<font color="{color}" size="22"><b>{esc(verdict)}</b></font>', BODY), Spacer(1, 16),
             RiskBar("Combined risk score", score, verdict), Spacer(1, 4),
             RiskBar("Static analysis", scan.get("risk_score") or 0, scan.get("verdict", "SAFE"))]
    if dyn:
        story += [Spacer(1, 4), RiskBar("Dynamic analysis", (dyn.get("risk") or {}).get("score", 0),
                                        (dyn.get("risk") or {}).get("verdict", "SAFE"))]
    story += [Spacer(1, 16), kv([
        ("File name", scan.get("file_name")), ("SHA-256", scan.get("sha256")),
        ("File size", _size(scan.get("file_size"))), ("Scan date", _fmt_date(scan.get("created_at"))),
        ("Analysis type", "Static + Dynamic (sandbox)" if dyn else "Static only"),
        ("Prepared for", (user or {}).get("username", "-")),
        ("Report generated", datetime.utcnow().strftime("%d %b %Y, %H:%M UTC"))])]
    return story


def _summary(scan, dyn):
    score, verdict = _combined(scan, dyn)
    report = scan.get("report") or {}
    static_f = report.get("findings", [])
    dyn_f = (dyn or {}).get("risk", {}).get("findings", [])
    allf = [("Static", f) for f in static_f] + [("Dynamic", f) for f in dyn_f]
    allf.sort(key=lambda x: SEV_ORDER.index(x[1].get("severity", "info")) if x[1].get("severity") in SEV_ORDER else 9)
    counts = {s: sum(1 for _, f in allf if f.get("severity") == s) for s in SEV_ORDER}

    text = {"MALICIOUS": "The sample shows clear malicious behaviour and should be treated as hostile. Do not install it on any real device.",
            "SUSPICIOUS": "The sample exhibits behaviour commonly seen in unwanted or potentially harmful apps. Manual review is recommended before use.",
            "SAFE": "No significant malicious indicators were found in the analysis performed. This does not guarantee the app is harmless."}[verdict]
    s = [Paragraph("1. Executive Summary", H1), Paragraph(text, BODY), Spacer(1, 6)]
    s.append(kv([("Verdict", Paragraph(f'<font color="{VERD.get(verdict)}"><b>{verdict}</b></font>', CELL)),
                 ("Combined risk score", f"{score} / 100"),
                 ("Findings", "  ·  ".join(f"{k.title()}: {v}" for k, v in counts.items())),
                 ("Dynamic run", "Completed in sandbox" if dyn else "Not performed")]))
    s.append(Paragraph("Top findings", H2))
    s.append(table(["Source", "Severity", "Finding", "Why it matters"],
                   [[src, badge(f.get("severity", "info")), esc(f.get("title"), 110), esc(f.get("detail"), 170)]
                    for src, f in allf[:10]], [18, 20, 56, 80], "No findings."))
    return s


def _sample(scan):
    pkg = (scan.get("report") or {}).get("package", {})
    h = pkg.get("hashes", {})
    s = [Paragraph("2. Sample Information", H1), kv([
        ("Application name", scan.get("app_name")), ("Package name", scan.get("package_name")),
        ("Version", f'{scan.get("version_name")} (code {scan.get("version_code")})'),
        ("Min / Target SDK", f'{scan.get("min_sdk")} / {scan.get("target_sdk")}'),
        ("MD5", h.get("md5", "-")), ("SHA-1", h.get("sha1", "-")), ("SHA-256", scan.get("sha256")),
        ("DEX files", pkg.get("dex_files", scan.get("dex_count"))), ("Total files in APK", pkg.get("total_files", "-")),
        ("Native ABIs", ", ".join(pkg.get("native_abis", [])) or "none"),
        ("Embedded payloads", ", ".join(pkg.get("embedded_payloads", [])) or "none")])]
    return s


def _static(scan):
    r = scan.get("report") or {}
    s = [PageBreak(), Paragraph("3. Static Analysis", H1)]
    man = r.get("manifest", {})
    s += [Paragraph("3.1 Manifest", H2), kv([
        ("Debuggable", man.get("debuggable")), ("Test only", man.get("test_only")),
        ("Allow backup", man.get("allow_backup")), ("Cleartext traffic allowed", man.get("cleartext_traffic")),
        ("Launcher activities", ", ".join(man.get("launcher_activities", [])) or "none"),
        ("Components", ", ".join(f"{k}: {v}" for k, v in (man.get("counts") or {}).items()) or "-"),
        ("Exported w/o permission", ", ".join(man.get("exported_without_permission", [])[:8]) or "none")])]

    perms = (r.get("permissions") or {}).get("requested", [])
    risky = [p for p in perms if p.get("level") not in (None, "normal", "low")][:40]
    s += [Paragraph("3.2 Permissions", H2), Paragraph(f"{len(perms)} permissions requested, {len(risky)} flagged as risky.", BODY), Spacer(1, 4),
          table(["Permission", "Level", "Category", "Note"],
                [[p.get("name", "").replace("android.permission.", ""), p.get("level"), p.get("category"), p.get("note")] for p in risky],
                [60, 22, 32, 60], "No risky permissions.")]

    certs = (r.get("certificate") or {}).get("certificates", [])
    s += [Paragraph("3.3 Signing Certificate", H2),
          table(["Subject", "Self-signed", "Valid", "Key", "SHA-256"],
                [[c.get("subject"), "yes" if c.get("self_signed") else "no",
                  f'{c.get("valid_from", "")} → {c.get("valid_to", "")}' + (" (EXPIRED)" if c.get("expired") else ""),
                  f'{c.get("key_type")} {c.get("key_bits")}', esc(c.get("sha256"), 24)] for c in certs],
                [48, 16, 44, 22, 44], "No certificate data.")]

    code = r.get("code", {})
    s += [Paragraph("3.4 Code & Suspicious APIs", H2),
          Paragraph(f"Obfuscation ratio: {((code.get('obfuscation') or {}).get('ratio', 0)):.2f} "
                    f"({(code.get('obfuscation') or {}).get('classes', 0)} classes sampled).", BODY), Spacer(1, 4),
          table(["API", "Count"], [[a.get("name"), a.get("count")] for a in code.get("suspicious_apis", [])[:25]],
                [130, 44], "No suspicious API usage.")]

    strings = r.get("strings", {})
    s += [Paragraph("3.5 Strings & Secrets", H2),
          table(["Type", "Count", "Sample"], [[x.get("type"), x.get("count"), x.get("sample")] for x in strings.get("secrets", [])],
                [40, 20, 114], "No hard-coded secrets detected.")]

    yara = r.get("yara", {})
    s += [Paragraph("3.6 YARA Matches", H2),
          table(["Rule", "Severity", "Description"],
                [[m.get("rule"), badge(m.get("severity", "info")), m.get("description")] for m in yara.get("matches", [])],
                [50, 22, 102], yara.get("note") or "No YARA rules matched.")]

    urls = r.get("urls", {})
    s += [Paragraph("3.7 Embedded URLs / Endpoints", H2),
          table(["URL", "Tags"], [[e.get("url"), ", ".join(e.get("tags", []))] for e in urls.get("endpoints", [])[:30]],
                [130, 44], "No endpoints extracted.")]

    s += [Paragraph("3.8 Static Findings", H2),
          table(["Severity", "Category", "Finding", "Detail", "Pts"],
                [[badge(f.get("severity", "info")), f.get("category"), f.get("title"), f.get("detail"), f.get("points")]
                 for f in r.get("findings", [])[:40]], [18, 24, 46, 78, 8], "No findings.")]
    return s


def _dynamic(dyn):
    if not dyn:
        return [PageBreak(), Paragraph("4. Dynamic Analysis", H1),
                Paragraph("Dynamic (sandbox) analysis has not been run for this sample. Start it from the dashboard "
                          "(Dynamic tab) and generate the report again to include runtime behaviour.", BODY)]
    m, risk = dyn.get("meta", {}), dyn.get("risk", {})
    s = [PageBreak(), Paragraph("4. Dynamic Analysis", H1),
         Paragraph("4.1 Sandbox environment", H2), kv([
             ("Emulator", f'{m.get("avd")} · Android {m.get("android_version")} (API {m.get("api_level")}, {m.get("abi")})'),
             ("Root access", m.get("rooted")), ("Observation window", f'{m.get("duration_seconds")} seconds'),
             ("API hooking (Frida)", f'active · {m.get("hooks_installed", 0)} hooks' if m.get("frida_active") else f'inactive · {m.get("frida_note", "")}'),
             ("Network capture", m.get("pcap_note") or "pcap captured at emulator level"),
             ("Stimulation", ", ".join(m.get("stimulation", [])) or "none")]),
         Spacer(1, 8), RiskBar("Dynamic risk", risk.get("score", 0), risk.get("verdict", "SAFE")),
         Paragraph("4.2 Dynamic findings", H2),
         table(["Severity", "Finding", "Detail / Evidence", "MITRE"],
               [[badge(f["severity"]), f["title"], esc(f.get("detail", ""), 180) + (" | " + esc("; ".join(f.get("evidence", [])[:3]), 200) if f.get("evidence") else ""), f.get("mitre", "")]
                for f in risk.get("findings", [])], [18, 52, 86, 18], "No suspicious runtime behaviour was observed.")]

    api = dyn.get("api_calls", {})
    s += [Paragraph("4.3 API call monitoring", H2)]
    if api.get("active"):
        s += [Paragraph(f'{api.get("total", 0)} sensitive API calls captured. By category: '
                        + ", ".join(f"{k} ({v})" for k, v in list(api.get("by_category", {}).items())[:12]), BODY), Spacer(1, 4),
              table(["API", "Calls", "Sample arguments"],
                    [[k, v, "; ".join(api.get("samples", {}).get(k, []))[:180]] for k, v in list(api.get("by_api", {}).items())[:30]],
                    [56, 14, 104])]
    else:
        s.append(Paragraph("API monitoring was not active: " + esc(api.get("note", "")), NOTE))

    net = dyn.get("network", {})
    real = [d for d in net.get("domains", []) if not d.get("noise")]
    s += [Paragraph("4.4 Network traffic (DNS / HTTP / HTTPS)", H2),
          Paragraph(f'{net.get("packets", 0)} packets · sent {_size(net.get("bytes_sent"))} · received {_size(net.get("bytes_received"))}'
                    + (f' · {esc(net.get("note"))}' if net.get("note") else ""), BODY), Spacer(1, 4),
          Paragraph("Contacted domains (system noise removed)", H2),
          table(["Domain", "DNS", "TLS", "Resolved IPs"], [[d["domain"], d["dns_queries"], d["tls_hellos"], ", ".join(d["resolved_ips"])] for d in real[:40]],
                [80, 14, 14, 66], "No external domains were contacted."),
          Paragraph("HTTP requests (cleartext)", H2),
          table(["Method", "Host", "Path", "Body"], [[h["method"], h["host"], h["path"], f'{h.get("body_bytes", 0)} B'] for h in net.get("http_requests", [])[:25]],
                [16, 60, 84, 14], "No cleartext HTTP requests."),
          Paragraph("Sockets opened by the app", H2),
          table(["Proto", "Remote", "Port", "Domain", "At"], [[c["proto"], c["ip"], c["port"], c.get("domain", ""), f'{c["first_seen"]}s'] for c in net.get("connections", [])[:30]],
                [14, 40, 16, 84, 20], "No outbound sockets observed.")]

    fs = dyn.get("filesystem", {})
    cnt = fs.get("counts", {})
    s += [Paragraph("4.5 File-system activity", H2),
          Paragraph(f'Created {cnt.get("created", 0)} · modified {cnt.get("modified", 0)} · deleted {cnt.get("deleted", 0)} files.', BODY), Spacer(1, 4),
          table(["Payload / executable file", "Type", "Size"], [[p["path"], p["type"], _size(p["size"])] for p in fs.get("payloads", [])], [120, 30, 24], "No dropped executables."),
          Spacer(1, 4),
          table(["Dropped file", "SHA-256"], [[d["path"], d["sha256"]] for d in fs.get("dropped_files", [])], [60, 114], "No files were recovered."),
          Spacer(1, 4), table(["Created files (first 25)", "Size"], [[c["path"], _size(c["size"])] for c in fs.get("created", [])[:25]], [150, 24])]

    perm = dyn.get("permissions", {})
    sp = perm.get("special_access", {})
    s += [Paragraph("4.6 Runtime permissions", H2),
          Paragraph(f'{len(perm.get("granted", []))} permissions granted · {len(perm.get("dangerous", []))} runtime (dangerous) permissions declared.', BODY), Spacer(1, 4),
          table(["Capability actually used (AppOps)", "Mode", "Last access"], [[o.get("label"), o.get("mode"), o.get("last_access")] for o in perm.get("ops_used", [])], [90, 30, 54], "No sensitive capability was exercised."),
          Spacer(1, 4),
          kv([("Accessibility service", sp.get("accessibility_service")), ("Device administrator", sp.get("device_admin")),
              ("Notification listener", sp.get("notification_listener")), ("Default SMS app", sp.get("default_sms_app"))])]

    pr, sv = dyn.get("processes", {}), dyn.get("services", {})
    s += [Paragraph("4.7 Process & service monitoring", H2),
          table(["PID", "Process", "First seen", "Peak RSS"], [[p["pid"], p["name"], f'{p["first_seen"]}s', f'{p["peak_rss_kb"]} KB'] for p in pr.get("processes", [])[:15]], [18, 90, 30, 36], "No process data."),
          Spacer(1, 4),
          table(["Child process spawned", "PID", "User"], [[c["name"], c["pid"], c["user"]] for c in pr.get("children", [])], [110, 20, 44], "App did not spawn child processes."),
          Spacer(1, 4),
          table(["Service", "Foreground", "Survived in background"], [[x["name"], "yes" if x["foreground"] else "no", "yes" if x.get("survived_background") else "no"] for x in sv.get("services", [])], [110, 28, 36], "No services observed.")]

    pe = dyn.get("persistence", {})
    s += [Paragraph("4.8 Persistence mechanisms", H2), kv([
        ("Repeating alarms", pe.get("alarms", {}).get("repeating", 0)), ("JobScheduler jobs", pe.get("jobs", 0)),
        ("Launcher icon hidden", pe.get("icon_hidden")), ("Respawned after kill", pe.get("respawned_after_kill")),
        ("Battery-optimisation exempt", pe.get("battery_exempt"))]), Spacer(1, 4),
          table(["Trigger", "Component", "Meaning"], [[r["action"].rsplit(".", 1)[-1], r["component"], r["meaning"]] for r in pe.get("boot_receivers", [])], [50, 74, 50], "No boot / trigger receivers registered.")]

    beh = dyn.get("behavior", {})
    s += [Paragraph("4.9 Behaviour timeline", H2),
          table(["Time", "Source", "Severity", "Event"], [[f'{e["t"]}s', e["source"], badge(e["severity"]), esc(e["title"] + (" — " + e["detail"] if e["detail"] else ""), 180)] for e in dyn.get("timeline", [])[:70]],
                [14, 22, 20, 118], "Timeline is empty."),
          Spacer(1, 4),
          table(["Notable log lines (logcat)"], [[f'{l["level"]}/{l["tag"]}: {l["message"]}'] for l in beh.get("notable_logs", [])[:20]], [174], "No notable log lines.")]
    return s


def _mitre(scan, dyn):
    rows = {}
    for f in ((scan.get("report") or {}).get("findings", []) + ((dyn or {}).get("risk", {}).get("findings", []))):
        if f.get("mitre"):
            rows.setdefault(f["mitre"], f["title"])
    return [Paragraph("5. MITRE ATT&amp;CK for Mobile (indicative mapping)", H1),
            table(["Technique ID", "Observed behaviour"], [[k, v] for k, v in sorted(rows.items())], [34, 140], "No techniques mapped."),
            Paragraph("Mappings are heuristic and should be validated by an analyst.", NOTE)]


def _iocs(scan, dyn):
    r = scan.get("report") or {}
    domains = sorted({*(r.get("urls", {}).get("domains", [])), *[d["domain"] for d in (dyn or {}).get("network", {}).get("domains", []) if not d.get("noise")]})
    ips = sorted({c["ip"] for c in (dyn or {}).get("network", {}).get("connections", [])})
    hashes = [("Sample SHA-256", scan.get("sha256"))] + [(f'Dropped: {d["path"].rsplit("/", 1)[-1]}', d["sha256"]) for d in (dyn or {}).get("filesystem", {}).get("dropped_files", [])]
    return [PageBreak(), Paragraph("6. Indicators of Compromise (IOCs)", H1),
            Paragraph("File hashes", H2), table(["Item", "SHA-256"], [[a, b] for a, b in hashes], [56, 118]),
            Paragraph("Domains", H2), table(["Domain"], [[d] for d in domains[:60]], [174], "None."),
            Paragraph("IP addresses", H2), table(["IP"], [[i] for i in ips[:40]], [174], "None.")]


def _recommendations(scan, dyn):
    _, verdict = _combined(scan, dyn)
    base = {"MALICIOUS": ["Do not install or run this APK on production or personal devices.",
                          "Block the SHA-256 hash and the listed domains / IPs at endpoint and network level.",
                          "If it was already installed: isolate the device, revoke accounts and passwords used on it, and factory-reset.",
                          "Report the sample to your security team / Play Protect."],
            "SUSPICIOUS": ["Review the high / medium findings with the app's vendor before allowing installation.",
                           "Deploy only to a test device until the flagged behaviours are explained.",
                           "Monitor network traffic of the app if it must be used."],
            "SAFE": ["No action required based on this analysis.",
                     "Keep monitoring: new versions should be re-scanned.",
                     "A clean result is not a guarantee: heavily obfuscated or time-delayed malware can evade analysis."]}[verdict]
    return [Paragraph("7. Recommendations", H1)] + [Paragraph(f"• {esc(x, None)}", BODY) for x in base] + [
        Spacer(1, 12), Paragraph("Disclaimer", H2),
        Paragraph("This report is generated automatically from static inspection and a time-limited sandbox run. "
                  "Results are indicative and may contain false positives or negatives. Analysts should validate critical findings manually.", NOTE)]


def build_pdf(scan: dict, dynamic: dict | None, user: dict | None = None) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=20 * mm,
                            bottomMargin=18 * mm, title=f"RUDRAVEKSH report - {scan.get('file_name', '')}",
                            author="RUDRAVEKSH")
    story = _cover(scan, dynamic, user) + [PageBreak()] + _summary(scan, dynamic) + [Spacer(1, 10)] + _sample(scan)
    story += _static(scan) + _dynamic(dynamic) + [PageBreak()] + _mitre(scan, dynamic) + _iocs(scan, dynamic) + [PageBreak()] + _recommendations(scan, dynamic)
    doc.build(story, onFirstPage=_cover_page, onLaterPages=_page)
    return buf.getvalue()
