"""Educational static checks; Werkzeug may use temporary storage for uploads."""
from __future__ import annotations

import hashlib
import io
import math
import os
from collections import Counter
from pathlib import Path
from zipfile import BadZipFile, ZipFile

from flask import Flask, render_template, request, send_file
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.utils import secure_filename
from advanced_features import explain_with_shap
from sanitizer import sanitize_ooxml, sanitize_pdf

MAX_UPLOAD_BYTES = 25 * 1024 * 1024
EXECUTABLE_SUFFIXES = {"exe", "scr", "bat", "cmd", "com", "msi", "ps1", "vbs", "js"}
DOCUMENT_SUFFIXES = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "jpeg", "png"}
DOCUMENT_SUFFIXES.update({"docm", "xlsm", "pptm"})
TEXT_SUFFIXES = {"txt", "csv", "log", "ps1", "js", "vbs", "bat", "cmd"}
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BYTES + 1024 * 1024
MAX_ARCHIVE_DEPTH = 2
MAX_ARCHIVE_ENTRIES = 200
MAX_EXPANDED_BYTES = 50 * 1024 * 1024
_YARA_ENGINE = None
_YARA_STATUS = "not initialized"


def yara_matches(data: bytes) -> tuple[list[dict], str]:
    global _YARA_ENGINE, _YARA_STATUS
    try:
        import yara_x
        if _YARA_ENGINE is None:
            rules_path = Path(__file__).parent / "yara_rules" / "fileshield_rules.yar"
            _YARA_ENGINE = yara_x.compile(rules_path.read_text(encoding="utf-8"))
            _YARA_STATUS = "YARA-X enabled - built-in FileShield rules loaded"
        results = _YARA_ENGINE.scan(data)
        matches = []
        for rule in results.matching_rules:
            metadata = dict(rule.metadata)
            evidence = [pattern.identifier for pattern in rule.patterns if pattern.matches]
            matches.append({
                "rule": rule.identifier,
                "description": str(metadata.get("description", "YARA rule matched")),
                "mitre": str(metadata.get("mitre", "")),
                "evidence": evidence,
            })
        return matches, _YARA_STATUS
    except ImportError:
        return [], "YARA-X is not installed. Run: python -m pip install -r requirements.txt"
    except Exception as exc:
        _YARA_STATUS = f"YARA unavailable: {exc}"
        return [], _YARA_STATUS


def scan_zip_members(data: bytes, depth: int = 0, budget: list[int] | None = None, chain: str = "") -> tuple[list[dict], list[str]]:
    """Inspect nested ZIP members in memory with depth and byte caps; never extract to disk."""
    budget = budget if budget is not None else [0]
    findings: list[dict] = []
    notes: list[str] = []
    if depth >= MAX_ARCHIVE_DEPTH:
        return findings, [f"Archive nesting limit reached at {chain or 'uploaded ZIP' }."]
    try:
        with ZipFile(io.BytesIO(data)) as zf:
            infos = zf.infolist()
            if len(infos) > MAX_ARCHIVE_ENTRIES:
                notes.append(f"Entry limit reached in {chain or 'uploaded ZIP'}.")
            for item in infos[:MAX_ARCHIVE_ENTRIES]:
                if item.is_dir():
                    continue
                if item.flag_bits & 0x1:
                    notes.append(f"Encrypted member not inspected: {chain}{item.filename}")
                    continue
                if budget[0] + item.file_size > MAX_EXPANDED_BYTES:
                    notes.append("Total expanded archive scan limit reached.")
                    break
                try:
                    with zf.open(item) as member:
                        payload = member.read(min(item.file_size, MAX_UPLOAD_BYTES) + 1)
                    if len(payload) > MAX_UPLOAD_BYTES:
                        notes.append(f"Oversized archive member not inspected: {chain}{item.filename}")
                        continue
                    budget[0] += len(payload)
                    kind, _ = identify_type(payload)
                    member_path = f"{chain}{item.filename}"
                    if kind == "Windows PE executable":
                        findings.append({"title": "Executable inside archive", "detail": f"Executable payload found at {member_path}.", "points": 25, "level": "high", "mitre": "T1204.002"})
                    member_yara, _ = yara_matches(payload)
                    for match in member_yara:
                        findings.append({"title": f"YARA: {match['rule']}", "detail": f"{match['description']} Location: {member_path}.", "points": 20, "level": "medium", "mitre": match.get("mitre", "")})
                    if payload.startswith((b"PK\x03\x04", b"PK\x05\x06")):
                        nested, nested_notes = scan_zip_members(payload, depth + 1, budget, member_path + " → ")
                        findings.extend(nested)
                        notes.extend(nested_notes)
                except (BadZipFile, OSError, RuntimeError, ValueError):
                    notes.append(f"Could not inspect archive member: {chain}{item.filename}")
    except (BadZipFile, OSError, ValueError):
        notes.append("ZIP archive could not be parsed safely.")
    return findings, notes


def entropy(data: bytes) -> float:
    sample = data[:65536]
    if not sample:
        return 0.0
    counts = Counter(sample)
    return -sum((n / len(sample)) * math.log2(n / len(sample)) for n in counts.values())


def identify_type(data: bytes) -> tuple[str, str]:
    if data.startswith(b"%PDF-"):
        return "PDF document", "pdf"
    if data.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        try:
            with ZipFile(io.BytesIO(data)) as zf:
                names = {x.filename.lower() for x in zf.infolist()[:2000]}
            if "word/document.xml" in names:
                macro = any(name.endswith("vbaproject.bin") for name in names)
                return ("Office Word macro-enabled document (DOCM)", "docm") if macro else ("Office Word document (DOCX)", "docx")
            if "xl/workbook.xml" in names:
                macro = any(name.endswith("vbaproject.bin") for name in names)
                return ("Office Excel macro-enabled workbook (XLSM)", "xlsm") if macro else ("Office Excel workbook (XLSX)", "xlsx")
            if "ppt/presentation.xml" in names:
                macro = any(name.endswith("vbaproject.bin") for name in names)
                return ("Office PowerPoint macro-enabled presentation (PPTM)", "pptm") if macro else ("Office PowerPoint presentation (PPTX)", "pptx")
        except (BadZipFile, OSError, ValueError):
            pass
        return "ZIP archive", "zip"
    if len(data) >= 64 and data[:2] == b"MZ":
        offset = int.from_bytes(data[0x3C:0x40], "little")
        if offset + 4 <= len(data) and data[offset:offset + 4] == b"PE\x00\x00":
            return "Windows PE executable", "exe"
    return "Unknown or unsupported type", ""


def scan_file(filename: str, data: bytes) -> dict:
    name = secure_filename(filename) or "uploaded-file"
    suffixes = [s.lower().lstrip(".") for s in Path(name).suffixes]
    extension = suffixes[-1] if suffixes else ""
    file_type, expected_extension = identify_type(data)
    if file_type == "Unknown or unsupported type" and extension in TEXT_SUFFIXES:
        file_type, expected_extension = "Text or script file", extension
    findings: list[dict] = []
    score = 0
    feature_values = {"entropy": entropy(data), "has_extension_mismatch": 0, "double_extension": 0,
                      "pdf_active_markers": 0, "has_vba": 0, "has_yara_match": 0, "archive_points": 0}

    if len(suffixes) >= 2 and suffixes[-2] in DOCUMENT_SUFFIXES and extension in EXECUTABLE_SUFFIXES:
        findings.append({"title": "Document-like double extension", "detail": f"The name ends in .{suffixes[-2]}.{extension}, which can make an executable look like a document.", "points": 35, "level": "high"})
        score += 35
        feature_values["double_extension"] = 1
    if expected_extension and extension and extension != expected_extension:
        findings.append({"title": "Filename and contents disagree", "detail": f"The contents look like {file_type}, but the filename ends in .{extension}.", "points": 25, "level": "medium"})
        score += 25
        feature_values["has_extension_mismatch"] = 1

    entropy_value = entropy(data)
    if entropy_value >= 7.2:
        findings.append({"title": "High byte entropy", "detail": f"The first 64 KiB has entropy {entropy_value:.2f}/8. This can happen in packed or compressed data and is not proof of malware.", "points": 15, "level": "low"})
        score += 15

    lowered = data.lower()
    if file_type == "PDF document":
        markers = [label for marker, label in ((b"/javascript", "JavaScript"), (b"/openaction", "OpenAction"), (b"/launch", "Launch action"), (b"/embeddedfile", "embedded file")) if marker in lowered]
        if markers:
            findings.append({"title": "PDF active-content markers", "detail": "Found: " + ", ".join(markers) + ". Review these markers; they do not alone prove malicious intent.", "points": 20, "level": "medium"})
            score += 20
            feature_values["pdf_active_markers"] = 1

    macro_present = False
    if file_type.startswith("Office "):
        try:
            with ZipFile(io.BytesIO(data)) as zf:
                macro_present = any("vbaproject.bin" in x.filename.lower() for x in zf.infolist()[:2000])
        except (BadZipFile, OSError, ValueError):
            pass
    if macro_present:
        findings.append({"title": "Office VBA project found", "detail": "The document package includes a VBA project. Macros may be legitimate; review the file source before opening it.", "points": 20, "level": "medium"})
        score += 20
        feature_values["has_vba"] = 1

    yara_results, yara_status = yara_matches(data)
    yara_points = 0
    yara_scored = False
    for match in yara_results:
        evidence = ", ".join(match.get("evidence", []))
        detail = match["description"] + (f" Matched indicators: {evidence}." if evidence else "")
        duplicate_signal = (
            (match["rule"] == "FileShield_PDF_Active_Content" and feature_values["pdf_active_markers"])
            or (match["rule"] == "FileShield_Office_VBA_Project" and feature_values["has_vba"])
        )
        points = 0 if duplicate_signal or yara_scored else 20
        if duplicate_signal:
            detail += " The same indicator was already counted in the score above."
        elif yara_scored:
            detail += " Another YARA match already contributed to the score; this finding is listed without adding duplicate points."
        findings.append({"title": f"YARA: {match['rule']}", "detail": detail, "points": points, "level": "medium", "mitre": match.get("mitre", "")})
        score += points
        yara_points += points
        yara_scored = yara_scored or points > 0
    feature_values["has_yara_match"] = int(yara_points > 0)
    archive_findings, archive_notes = ([], [])
    if file_type == "ZIP archive":
        archive_findings, archive_notes = scan_zip_members(data)
        findings.extend(archive_findings)
        feature_values["archive_points"] = min(100, sum(item["points"] for item in archive_findings))
        score += feature_values["archive_points"]

    score = min(score, 100)
    band = "Low" if score < 30 else "Medium" if score < 60 else "High"
    if not findings:
        findings.append({"title": "No configured warning rule matched", "detail": "FileShield checks a limited set of static indicators. A low score does not prove the file is safe.", "points": 0, "level": "info"})

    coverage_notes = ["The file was not executed.", "Static indicators cannot confirm runtime behavior."] + archive_notes
    if file_type == "Unknown or unsupported type":
        coverage = "Limited"
        coverage_notes.append("The file type was not recognized by FileShield's basic signature checks; YARA rules were still applied to its bytes.")
    elif file_type == "ZIP archive":
        coverage = "Complete" if not archive_notes else "Partial"
        coverage_notes.append("ZIP members were scanned in memory within configured depth and expanded-size limits.")
    elif file_type.startswith("Office "):
        coverage = "Partial"
        coverage_notes.append("The package directory and VBA project presence are checked; macro code and embedded objects are not deeply analyzed.")
    elif file_type == "PDF document":
        coverage = "Partial"
        coverage_notes.append("A few PDF markers are checked; the document is not fully parsed.")
    elif file_type == "Text or script file":
        coverage = "Partial"
        coverage_notes.append("The text is checked as data with YARA rules; no script is executed and no language-specific parser is used.")
    else:
        coverage = "Partial"
        coverage_notes.append("Only basic file signatures and indicators are checked; executable behavior is not analyzed.")

    ml = explain_with_shap(feature_values)
    mitre_tags = sorted({item.get("mitre", "") for item in findings if item.get("mitre")})
    return {"filename": name, "size": len(data), "detected_type": file_type,
            "sha256": hashlib.sha256(data).hexdigest(), "md5": hashlib.md5(data).hexdigest(),
            "entropy": entropy_value, "score": score, "band": band,
            "findings": findings, "coverage": coverage, "coverage_notes": coverage_notes,
            "yara_status": yara_status, "mitre_tags": mitre_tags, "ml": ml}


@app.get("/")
def index():
    return render_template("index.html", max_mb=MAX_UPLOAD_BYTES // (1024 * 1024), error=None, sanitize_error=None)


@app.post("/scan")
def scan():
    uploaded = request.files.get("file")
    if uploaded is None or not uploaded.filename:
        return render_template("index.html", max_mb=25, error="Choose a file to scan."), 400
    data = uploaded.stream.read(MAX_UPLOAD_BYTES + 1)
    if len(data) > MAX_UPLOAD_BYTES:
        return render_template("index.html", max_mb=25, error="This file is over the 25 MB upload limit."), 413
    if not data:
        return render_template("index.html", max_mb=25, error="The selected file is empty."), 400
    return render_template("report.html", report=scan_file(uploaded.filename, data))


@app.post("/sanitize")
def sanitize():
    uploaded = request.files.get("file")
    if uploaded is None or not uploaded.filename:
        return render_template("index.html", max_mb=25, error=None, sanitize_error="Choose a PDF or Office file to sanitize."), 400
    data = uploaded.stream.read(MAX_UPLOAD_BYTES + 1)
    if len(data) > MAX_UPLOAD_BYTES:
        return render_template("index.html", max_mb=25, error=None, sanitize_error="File is over the 25 MB upload limit."), 413
    file_type, _ = identify_type(data)
    if file_type == "PDF document":
        cleaned, removed, error = sanitize_pdf(data)
    elif file_type.startswith("Office "):
        cleaned, removed, error = sanitize_ooxml(data)
    else:
        cleaned, removed, error = None, [], "Sanitization supports PDF and OOXML Office files only."
    if error or cleaned is None:
        return render_template("index.html", max_mb=25, error=None, sanitize_error=error or "No supported active content was found."), 400
    stem = secure_filename(Path(uploaded.filename).stem) or "file"
    suffix = Path(secure_filename(uploaded.filename)).suffix.lower()
    if suffix == ".docm":
        suffix = ".docx"
    elif suffix == ".xlsm":
        suffix = ".xlsx"
    elif suffix == ".pptm":
        suffix = ".pptx"
    if not suffix:
        suffix = ".pdf" if file_type == "PDF document" else ".docx"
    response = send_file(io.BytesIO(cleaned), as_attachment=True, download_name=f"{stem}_sanitized{suffix}", mimetype="application/octet-stream")
    response.headers["X-FileShield-Removed"] = str(len(removed))
    response.headers["X-FileShield-Notice"] = "Best-effort sanitization; scan output before use."
    return response


@app.errorhandler(RequestEntityTooLarge)
def too_large(_error):
    message = "Upload is too large. The limit is 25 MB."
    if request.path == "/sanitize":
        return render_template("index.html", max_mb=25, error=None, sanitize_error=message), 413
    return render_template("index.html", max_mb=25, error=message, sanitize_error=None), 413


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5000")), debug=False)
