# AI-Sentinel

<!-- Add 1-2 real UI screenshots in /assets/ -->

Multi-module cybersecurity threat analysis web application built with Flask, scikit-learn, and OpenCV for inspecting suspicious URLs, messages, QR codes, IP addresses, emails, and media files.

## Architecture & Modules

All analysis routes are served through `app.py` (`templates/index.html` + `static/`):

- **Phishing URL & Domain Analyzer:** Checks domains against a trusted Indian banks & official portals whitelist, runs `SequenceMatcher` typosquatting detection, classifies URLs with a pre-trained `scikit-learn` TF-IDF + classifier pipeline (`vectorizer.pkl`, `phishing.pkl`), and optionally queries VirusTotal v3.
- **Email & SMS Scanners:** Extracts embedded URLs, checks sender/domain authenticity, and optionally summarizes risk via NVIDIA NIM (`meta/llama-3.1-8b-instruct`).
- **QR Payload Inspector:** Decodes QR codes locally with OpenCV (`cv2.QRCodeDetector`), with an optional API-Ninjas fallback, and inspects extracted payloads.
- **IP & Breach Checks:** Validates public/private IP ranges, queries VirusTotal IP reputation (when configured), and checks email exposure against the XposedOrNot API.
- **Document & Media Prototypes:**
  - **Aadhaar Format Validator:** Offline 12-digit Verhoeff checksum validation.
  - **Screenshot Tampering Check (Prototype):** Heuristic JPEG Error Level Analysis (ELA) using Pillow (`ImageChops` / `ImageStat`).
  - **Deepfake / Video Check (Prototype):** Frame/media inspection prototype via OpenCV.
- **Sparky Assistant:** Local rule-based fallback with optional NVIDIA NIM chat completion (`/sparky_chat`).

## Tech Stack

- **Backend:** <img src="https://cdn.jsdelivr.net/gh/devicons/devicon@latest/icons/python/python-original.svg" width="16" height="16" align="top" alt="Python" /> **Python**, <picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.simpleicons.org/flask/FFFFFF" /><img src="https://cdn.simpleicons.org/flask/18181B" width="16" height="16" align="top" alt="Flask" /></picture> **Flask**
- **ML & Vision:** <img src="https://cdn.jsdelivr.net/gh/devicons/devicon@latest/icons/scikitlearn/scikitlearn-original.svg" width="16" height="16" align="top" alt="scikit-learn" /> **scikit-learn**, <img src="https://cdn.jsdelivr.net/gh/devicons/devicon@latest/icons/numpy/numpy-original.svg" width="16" height="16" align="top" alt="NumPy" /> **NumPy**, <img src="https://cdn.jsdelivr.net/gh/devicons/devicon@latest/icons/opencv/opencv-original.svg" width="16" height="16" align="top" alt="OpenCV" /> **OpenCV** (`opencv-python`), Pillow
- **Network & OSINT:** Requests, `dnspython`, `python-whois`, `phonenumbers`
- **Frontend:** <img src="https://cdn.jsdelivr.net/gh/devicons/devicon@latest/icons/html5/html5-original.svg" width="16" height="16" align="top" alt="HTML" /> **HTML** / <img src="https://cdn.jsdelivr.net/gh/devicons/devicon@latest/icons/tailwindcss/tailwindcss-original.svg" width="16" height="16" align="top" alt="Tailwind CSS" /> **Tailwind CSS** (`templates/index.html`, `static/`)

## Run Locally

1. **Clone and create a virtual environment:**
   ```bash
   git clone https://github.com/ompandey-eng2804/AI-Sentinel.git
   cd AI-Sentinel
   python -m venv .venv
   # Windows:
   .venv\Scripts\activate
   # Linux/macOS:
   source .venv/bin/activate
   ```

2. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

3. **Configure optional API keys:**
   ```bash
   cp .env.example .env
   # Add VIRUSTOTAL_API_KEY, API_NINJAS_KEY, and NVIDIA_API_KEY if using external APIs
   ```

4. **Start the server:**
   ```bash
   python app.py
   ```
   Open `http://127.0.0.1:5001` in your browser.

## Current Status

Working hackathon/exhibition prototype. Core URL ML classification, Verhoeff checksum validation, OpenCV QR decoding, and XposedOrNot lookups run end-to-end; screenshot ELA and video checks are heuristic prototypes.
