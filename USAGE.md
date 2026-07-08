# HybridShield AI — Installation and Usage Guide

This guide walks you through installing, configuring, and using HybridShield AI
from a clean machine. Estimated time: 15–20 minutes.

---

## 1. Prerequisites

| Requirement | Version / Notes |
|---|---|
| Python | 3.9 – 3.12 |
| Git | any recent version |
| Tesseract OCR | required only for the visual (OCR) module |
| VirusTotal API key | optional; the reputation module is skipped if absent |
| RAM | 4 GB minimum (the model loads ~75 MB) |
| OS | Windows, macOS, or Linux |

---

## 2. Installation

### 2.1 Get the code

```bash
git clone https://github.com/zaouimed00-oss/HybridShield-AI.git
cd HybridShield-AI
```

### 2.2 Create an isolated environment (recommended)

```bash
python -m venv .venv
# Windows:
.venv\Scripts\activate
# macOS / Linux:
source .venv/bin/activate
```

You should see `(.venv)` at the start of your prompt.

### 2.3 Install the Python dependencies

```bash
pip install -r requirements.txt
playwright install chromium
```

### 2.4 Install Tesseract OCR (for the visual module)

- **Windows:** download the installer from
  https://github.com/UB-Mannheim/tesseract/wiki and install it. The default path
  `C:\Program Files\Tesseract-OCR\tesseract.exe` is detected automatically.
- **macOS:** `brew install tesseract`
- **Linux (Debian/Ubuntu):** `sudo apt install tesseract-ocr`

> If Tesseract is not installed, every other module still works; only the OCR
> module reports that it is unavailable.

---

## 3. Configuration

### 3.1 VirusTotal API key (optional but recommended)

1. Create a free account at https://www.virustotal.com/gui/join-us
2. Copy your key from https://www.virustotal.com/gui/my-apikey
3. Copy `.env.example` to `.env` and paste your key:

   ```
   VT_API_KEY=your_personal_key_here
   ```

Your key stays local; `.env` is never committed (it is listed in `.gitignore`).
The free tier allows ~4 requests/minute, which the platform respects automatically.

---

## 4. Running the platform

### 4.1 Web interface (recommended)

```bash
streamlit run app.py
```

Your browser opens at `http://localhost:8501`. Enter a URL, press **Scan**, and
read the Risk Score, the decision, the per-module evidence, and download the PDF
report. The **Statistics** page summarizes your scan history.

### 4.2 Command line (single scan)

```bash
python app.py --url https://example.com
```

Prints the decision and the Risk Score. Useful for scripting or batch checks.

### 4.3 Reproduce the paper's results

```bash
# Random Forest report (Table 5 / Fig. 6 / Supplementary S1.1)
python -m src.lexical.train_lexical

# Full 10-model benchmark (Table 4 / Supplementary S1)
python -m evaluation.evaluate_models
```

Both use a fixed stratified 80/20 split (`random_state=42`), so the printed
accuracy matches the paper to the last digit (Random Forest: `0.9532674719145441`).

---

## 5. Trying it out (safe test URLs)

Legitimate (should be SAFE):

```
https://www.google.com
https://github.com
https://www.wikipedia.org
```

Official harmless test URLs (designed to trigger phishing/malware detectors):

```
http://testsafebrowsing.appspot.com/s/phishing.html
https://www.wicar.org/test-malware.html
```

Phishing-pattern URLs (fake/reserved hosts, lead nowhere real):

```
http://paypal-account-verify-login.xyz/signin
http://apple.com-verify-icloud.duckdns.org/login
http://192.0.2.44/microsoft/office365/login.php
```

> Note: a phishing site that has already been taken down may score low, because
> the live-analysis modules (DNS, browser, HTML, OCR) have nothing left to
> inspect. This is expected behavior, discussed in the paper.

---

## 6. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| Blank page in the browser | Wait ~30 s for the model to load, then refresh (Ctrl+R). |
| `ModuleNotFoundError` | Re-run `pip install -r requirements.txt` inside the activated venv. |
| `tesseract is not installed` | Install Tesseract (Section 2.4); or ignore if you don't need OCR. |
| Browser module errors | Run `playwright install chromium`. |
| VirusTotal errors / empty | Add your key to `.env`, or ignore; the module is optional. |
| Slow first scan (10–20 s) | Normal: browser rendering + OCR + external APIs run in parallel. |

---

## 7. Project layout

See the "Repository structure" section of the [README](README.md).

For notes on how the code maps to the paper, see
[`docs/PAPER_ALIGNMENT.md`](docs/PAPER_ALIGNMENT.md).
