import csv
import io
import os
import re
from pathlib import Path

from flask import Flask, jsonify, render_template, request
from werkzeug.exceptions import RequestEntityTooLarge

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024  # 10 MB upload limit
app.config["JSON_SORT_KEYS"] = False

ALLOWED_EXTENSIONS = {".txt", ".log", ".csv", ".pdf", ".docx", ".xlsx"}

# Pattern-based prototype rules. These identify likely matches, not verified identities.
PATTERNS = [
    ("Email address", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "medium"),
    ("Phone number", re.compile(r"(?<!\w)(?:\+?\d{1,3}[-.\s]?)?(?:\d{10})(?!\w)"), "medium"),
    ("Aadhaar-like number", re.compile(r"(?<!\d)\d{4}\s?\d{4}\s?\d{4}(?!\d)"), "high"),
    ("Credit-card-like number", re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)"), "high"),
    # Capture only the secret value, not the label such as API_KEY= or Password:
    ("API key / token / password value", re.compile(
        r"(?i)\b(?:api[_ -]?key|access[_ -]?token|secret[_ -]?key|password)\s*[:=]\s*([^\s,;]+)"
    ), "high"),
    ("IP address", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"), "low"),
]

SENSITIVE_TERMS = {
    "password": ("Credential keyword", "medium"),
    "confidential": ("Confidentiality keyword", "medium"),
    "private key": ("Private-key keyword", "high"),
    "bank account": ("Financial keyword", "medium"),
    "medical record": ("Health-record keyword", "medium"),
    "date of birth": ("Personal-data keyword", "medium"),
}


def mask_value(value):
    """Return a short masked preview; never return the full detected value."""
    if len(value) <= 2:
        return "•" * len(value)
    return value[:2] + "•" * min(8, len(value) - 2)


def luhn_valid(value):
    """Validate a candidate payment-card number using the Luhn checksum."""
    digits = re.sub(r"\D", "", value)
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    parity = len(digits) % 2
    for index, char in enumerate(digits):
        digit = int(char)
        if index % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def redact_findings(findings):
    """Mask detected values in API responses while preserving location metadata."""
    for finding in findings:
        finding["matched"] = mask_value(finding.get("matched", ""))
    return findings




def mask_spans(text, findings, base_offset=0):
    """Mask all finding spans that overlap a supplied text slice."""
    result = text
    spans = []
    for item in findings:
        start = max(item["start"], base_offset)
        end = min(item["end"], base_offset + len(text))
        if start < end:
            spans.append((start - base_offset, end - base_offset))
    for start, end in sorted(spans, reverse=True):
        result = result[:start] + mask_value(result[start:end]) + result[end:]
    return result


def scan_text(text):
    """Scan a text string and return sorted findings with character offsets."""
    findings = []
    for label, pattern, severity in PATTERNS:
        for match in pattern.finditer(text):
            # For credential assignments, group 1 is only the sensitive value.
            # For all other patterns, the whole match is the sensitive value.
            group = 1 if match.lastindex else 0
            value = match.group(group)
            if label == "Credit-card-like number" and not luhn_valid(value):
                continue
            findings.append({
                "type": label,
                "severity": severity,
                "start": match.start(group),
                "end": match.end(group),
                "matched": value,
            })

    lower = text.lower()
    for term, (label, severity) in SENSITIVE_TERMS.items():
        start = 0
        while True:
            idx = lower.find(term, start)
            if idx < 0:
                break
            findings.append({
                "type": label,
                "severity": severity,
                "start": idx,
                "end": idx + len(term),
                "matched": text[idx:idx + len(term)],
            })
            start = idx + len(term)

    # Remove exact duplicate spans and keep stable document order.
    unique = {}
    for item in findings:
        key = (item["start"], item["end"], item["type"])
        unique[key] = item
    ordered = sorted(unique.values(), key=lambda item: (item["start"], item["end"]))
    return ordered


def line_for_offset(text, offset):
    """1-based physical line number for a character offset in extracted text."""
    return text.count("\n", 0, offset) + 1


def add_text_locations(text, findings, source_label="Text input"):
    lines = text.splitlines() or [""]
    for item in findings:
        line_no = line_for_offset(text, item["start"])
        item["location"] = f"Line {line_no}"
        item["line"] = line_no
        item["source"] = source_label
        # The interface reports only the exact matched substring and its location.
        item.pop("context", None)
        item.pop("excerpt", None)
    return findings


def extract_txt(data):
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = data.decode("latin-1")
    return [{"text": text, "location": "Text file", "source": "TXT"}]


def extract_csv(data):
    decoded = data.decode("utf-8-sig", errors="replace")
    rows = []
    for row_no, row in enumerate(csv.reader(io.StringIO(decoded)), start=1):
        for col_no, value in enumerate(row, start=1):
            if value and value.strip():
                rows.append({
                    "text": value,
                    "location": f"Row {row_no}, column {col_no}",
                    "source": "CSV",
                })
    return rows


def extract_pdf(data):
    try:
        from pypdf import PdfReader
    except ImportError as exc:
        raise RuntimeError("PDF support is not installed. Run: py -m pip install -r requirements.txt") from exc
    reader = PdfReader(io.BytesIO(data))
    extracted = []
    for page_no, page in enumerate(reader.pages, start=1):
        page_text = page.extract_text() or ""
        for line_no, line in enumerate(page_text.splitlines(), start=1):
            if line.strip():
                extracted.append({
                    "text": line,
                    "location": f"Page {page_no}, line {line_no}",
                    "source": "PDF",
                })
    if not extracted:
        raise ValueError("No selectable text was found in this PDF. It may be a scanned image; OCR is not included.")
    return extracted


def extract_docx(data):
    try:
        from docx import Document
    except ImportError as exc:
        raise RuntimeError("DOCX support is not installed. Run: py -m pip install -r requirements.txt") from exc
    document = Document(io.BytesIO(data))
    extracted = []
    for paragraph_no, paragraph in enumerate(document.paragraphs, start=1):
        content = paragraph.text or ""
        for line_no, line in enumerate(content.splitlines() or [content], start=1):
            if line.strip():
                extracted.append({
                    "text": line,
                    "location": f"Paragraph {paragraph_no}, line {line_no}",
                    "source": "DOCX",
                })
    # Include table cells; Word's visual page/line positions are layout-dependent.
    for table_no, table in enumerate(document.tables, start=1):
        for row_no, row in enumerate(table.rows, start=1):
            for col_no, cell in enumerate(row.cells, start=1):
                if cell.text.strip():
                    extracted.append({
                        "text": cell.text,
                        "location": f"Table {table_no}, row {row_no}, column {col_no}",
                        "source": "DOCX",
                    })
    return extracted


def extract_xlsx(data):
    try:
        from openpyxl import load_workbook
    except ImportError as exc:
        raise RuntimeError("XLSX support is not installed. Run: py -m pip install -r requirements.txt") from exc
    workbook = load_workbook(io.BytesIO(data), read_only=True, data_only=True)
    extracted = []
    try:
        for sheet in workbook.worksheets:
            for row in sheet.iter_rows():
                for cell in row:
                    if cell.value is not None and str(cell.value).strip():
                        extracted.append({
                            "text": str(cell.value),
                            "location": f"Sheet '{sheet.title}', cell {cell.coordinate}",
                            "source": "XLSX",
                        })
    finally:
        workbook.close()
    return extracted


def extract_document(filename, data):
    extension = Path(filename).suffix.lower()
    if extension not in ALLOWED_EXTENSIONS:
        raise ValueError("Unsupported file type. Upload TXT, LOG, CSV, PDF, DOCX or XLSX.")
    if extension in {".txt", ".log"}:
        return extract_txt(data)
    if extension == ".csv":
        return extract_csv(data)
    if extension == ".pdf":
        return extract_pdf(data)
    if extension == ".docx":
        return extract_docx(data)
    if extension == ".xlsx":
        return extract_xlsx(data)
    raise ValueError("Could not determine how to read this file.")


def scan_document_segments(segments):
    findings = []
    for segment_index, segment in enumerate(segments):
        text = segment["text"]
        segment_findings = scan_text(text)
        if segment["source"] in {"TXT", "LOG"} and segment["location"] == "Text file":
            add_text_locations(text, segment_findings, source_label=segment["source"])
        else:
            for item in segment_findings:
                item["location"] = segment["location"]
                item["source"] = segment["source"]
                item["line"] = None
                item.pop("context", None)
                item.pop("excerpt", None)
        for item in segment_findings:
            item["segment_index"] = segment_index
            findings.append(item)
    return findings


def make_summary(findings, characters=0, words=0):
    return {
        "findings": findings,
        "count": len(findings),
        "high": sum(1 for f in findings if f["severity"] == "high"),
        "medium": sum(1 for f in findings if f["severity"] == "medium"),
        "low": sum(1 for f in findings if f["severity"] == "low"),
        "characters": characters,
        "words": words,
    }


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/scan", methods=["POST"])
def scan():
    payload = request.get_json(silent=True) or {}
    text = str(payload.get("text", ""))[:100_000]
    findings = redact_findings(add_text_locations(text, scan_text(text)))
    return jsonify(make_summary(findings, len(text), len(text.split())))


@app.route("/upload", methods=["POST"])
def upload():
    uploaded = request.files.get("file")
    if uploaded is None or not uploaded.filename:
        return jsonify({"error": "Choose a file before scanning."}), 400
    filename = uploaded.filename.replace("\\", "/").split("/")[-1]
    filename = re.sub(r"^[A-Za-z]:", "", filename).lstrip("/")
    if not filename or filename in {".", ".."}:
        return jsonify({"error": "Invalid filename."}), 400
    try:
        data = uploaded.read(app.config["MAX_CONTENT_LENGTH"] + 1)
        if len(data) > app.config["MAX_CONTENT_LENGTH"]:
            return jsonify({"error": "File is larger than the 10 MB upload limit."}), 413
        segments = extract_document(filename, data)
        findings = redact_findings(scan_document_segments(segments))
        all_text = "\n".join(segment["text"] for segment in segments)
        result = make_summary(findings, len(all_text), len(all_text.split()))
        result["filename"] = filename
        result["file_type"] = Path(filename).suffix.lower().lstrip(".").upper()
        result["locations_note"] = {
            "TXT/LOG": "Physical line number in the text file.",
            "PDF": "PDF page and extracted text-line number. Scanned-image PDFs need OCR.",
            "DOCX": "Paragraph and line within the paragraph, or table row and column. Word page layout is not fixed.",
            "CSV": "Row and column number.",
            "XLSX": "Worksheet name and cell address.",
        }.get(result["file_type"], "Extracted document location.")
        return jsonify(result)
    except (ValueError, RuntimeError) as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception:
        app.logger.exception("Document processing failed")
        return jsonify({"error": "The file could not be read. Check that it is a valid, unencrypted document of a supported type."}), 400


@app.errorhandler(RequestEntityTooLarge)
def file_too_large(_error):
    return jsonify({"error": "File is larger than the 10 MB upload limit."}), 413


if __name__ == "__main__":
    # Local development only. Do not expose the debug server to the internet.
    debug_mode = os.environ.get("LEAKGUARD_DEBUG", "0").strip().lower() in {"1", "true", "yes"}
    app.run(host="127.0.0.1", port=5000, debug=debug_mode)
