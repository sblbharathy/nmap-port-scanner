"""Excel and log output. Both contain open ports only."""
import logging
from collections import Counter
from datetime import datetime
from pathlib import Path

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

from .severity import LEVELS, sort_key

COLORS = {"Critical": "C00000", "High": "F4B084", "Medium": "FFE699", "Low": "C6E0B4", "Info": "DDEBF7"}
HEADERS = ["Host", "Hostname", "Port", "Protocol", "Service", "Version", "Severity", "Why it matters", "Recommendation"]


def sorted_findings(findings):
    return sorted(findings, key=lambda f: (sort_key(f.severity), f.host, f.port))


def write_excel(findings, path: Path, meta: dict) -> None:
    wb = Workbook()
    ws = wb.active
    ws.title = "Open Ports"
    ws.append(HEADERS)
    for c in ws[1]:
        c.font = Font(bold=True, color="FFFFFF")
        c.fill = PatternFill("solid", fgColor="16202E")
    for f in sorted_findings(findings):
        ws.append([f.host, f.hostname, f.port, f.protocol.upper(), f.service, f.version, f.severity, f.reason, f.recommendation])
        cell = ws.cell(row=ws.max_row, column=7)
        cell.fill = PatternFill("solid", fgColor=COLORS.get(f.severity, "FFFFFF"))
        cell.font = Font(bold=True, color="FFFFFF" if f.severity == "Critical" else "000000")
    widths = [16, 22, 8, 10, 16, 26, 11, 55, 50]
    for i, w in enumerate(widths, 1):
        ws.column_dimensions[get_column_letter(i)].width = w
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = ws.dimensions
    for row in ws.iter_rows(min_row=2):
        for c in row[7:9]:
            c.alignment = Alignment(wrap_text=True, vertical="top")

    s = wb.create_sheet("Summary")
    s.append(["Scan summary"])
    s["A1"].font = Font(bold=True, size=14)
    for k, v in meta.items():
        s.append([k, str(v)])
    s.append([])
    s.append(["Severity", "Open ports"])
    counts = Counter(f.severity for f in findings)
    for lvl in LEVELS:
        s.append([lvl, counts.get(lvl, 0)])
        s.cell(row=s.max_row, column=1).fill = PatternFill("solid", fgColor=COLORS[lvl])
    s.append([])
    s.append(["Host", "Open ports"])
    for host, n in Counter(f.host for f in findings).most_common():
        s.append([host, n])
    s.column_dimensions["A"].width = 24
    s.column_dimensions["B"].width = 60
    wb.save(path)


def write_log(findings, path: Path, meta: dict) -> None:
    logger = logging.getLogger(f"portscan-{path.name}")
    logger.handlers.clear()
    logger.setLevel(logging.INFO)
    logger.propagate = False
    handler = logging.FileHandler(path, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s | %(message)s", "%Y-%m-%d %H:%M:%S"))
    logger.addHandler(handler)
    logger.info("SCAN | " + " | ".join(f"{k}={v}" for k, v in meta.items()))
    for f in sorted_findings(findings):
        logger.info(f"OPEN | {f.host} | {f.port}/{f.protocol} | {f.service or '-'} | {f.version or '-'} | {f.severity} | {f.reason}")
    handler.close()
    logger.removeHandler(handler)


def write_reports(findings, outdir: str, meta: dict):
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    xlsx, log = out / f"scan_{stamp}.xlsx", out / f"scan_{stamp}.log"
    write_excel(findings, xlsx, meta)
    write_log(findings, log, meta)
    return xlsx, log
