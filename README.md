# LeakGuard — Sensitive Data Leakage Detection

A local Flask student-project prototype that scans pasted text and uploaded documents for likely sensitive information, then reports the location of each finding.

## Features

- Dashboard for pasted-text scanning and uploaded-file scanning.
- Detection patterns for email addresses, phone numbers, Aadhaar-like numbers, credit-card-like number patterns, credential/token assignments and IPv4 addresses.
- Context keyword checks for `password`, `confidential`, `private key`, `bank account`, `medical record` and `date of birth`.
- Masked match previews, severity labels, summary counts and JSON report export.
- Upload support: `.txt`, `.log`, `.csv`, `.pdf`, `.docx`, `.xlsx`.
- Location reporting:
  - TXT/LOG: physical line number.
  - PDF: page number and extracted text-line number.
  - DOCX: paragraph and line within paragraph, or table/row/column.
  - CSV: row and column.
  - XLSX: worksheet and cell address.
- Uploaded files are processed in memory and are not intentionally saved to disk.
- Upload size limit: 10 MB.

## Requirements

- Python 3.10 or newer.
- Windows, macOS or Linux.

## Run on Windows PowerShell

Open PowerShell in the `LeakGuard_Final_Project` folder and run:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
py -m pip install --upgrade pip
py -m pip install -r requirements.txt
py app.py
```

If PowerShell blocks virtual-environment activation, run these commands instead:

```powershell
py -m pip install -r requirements.txt
py app.py
```

Open this address in your browser:

`http://127.0.0.1:5000`

Keep the terminal window open while using the website. Press `Ctrl + C` in the terminal to stop the server.

## Automated tests

Run the regression suite locally:

```bash
python -m unittest -v
```

GitHub Actions runs the suite on Python 3.10, 3.11 and 3.12 for pushes to `main` and pull requests. Tests cover detection rules, masked API output, line locations, upload validation, filename normalization, dashboard rendering and input/upload limits.

## How to use

1. Open the dashboard.
2. Under **Upload a document**, choose a supported file.
3. Click **Scan uploaded file**.
4. Review each finding's type, severity, masked value and location.
5. Export the results as a JSON report if required.
6. You can also paste text into the text scanner and scan it directly.

## Important location notes

- A TXT/LOG line number refers to a physical line separated by newline characters.
- A PDF location is based on the text extracted by `pypdf`. The line number is an extracted text line on that page, not necessarily the visual line number seen in a PDF viewer.
- DOCX files reflow according to page size, fonts and Word settings. This project therefore reports paragraph and paragraph-line locations instead of claiming a fixed page number.
- CSV and XLSX locations are reported as row/column or sheet/cell.
- Scanned-image PDFs do not contain selectable text. OCR is not included in this version; such files return a helpful message.

## Detection limitations and safe use

- Detection is regex/keyword based. Despite the project title, this version does not use a trained NLP or machine-learning model.
- Results are heuristic and may include false positives or miss sensitive information.
- Aadhaar-like values are format-based candidates and are not validated against government records. Credit-card candidates are filtered using the Luhn checksum, which still does not verify that a card is real or active.
- The scanner does not prove that a match is genuinely sensitive.
- Use synthetic/demo data for academic demonstrations. Do not upload real IDs, credentials, customer records or medical documents.
- Files are read in memory, but the local Flask server receives the uploaded content. API results mask detected values; do not treat this as a substitute for secure handling. Do not expose the development server publicly.
- This is not a production DLP/security product. Debug mode is disabled by default. Set `LEAKGUARD_DEBUG=1` only for local development; never enable it on a public deployment.
