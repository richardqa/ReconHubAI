# ReconHub AI

AI-powered network reconnaissance and vulnerability assessment platform.

ReconHub AI combines network discovery, vulnerability intelligence,
CPE applicability analysis and local artificial intelligence
in a unified security dashboard.

## Features

- Live network reconnaissance with Nmap.
- Asset, operating system and service discovery.
- XML parsing and scan history.
- NVD API 2.0 integration.
- CVE and CVSS vulnerability intelligence.
- CPE applicability evaluation engine.
- Local AI analysis using Mistral 7B and LM Studio.
- AI-assisted mitigation recommendations.
- Authorized target validation.

## Architecture

```mermaid
flowchart TD
    A[React and Vite Dashboard] <--> B[FastAPI Backend]
    B --> C[Nmap Scan Manager]
    C --> D[Authorized Lab Assets]
    C --> E[XML Parser and Inventory]
    E --> F[CPE Engine]
    B --> G[NVD API 2.0]
    G --> F
    F --> H[Vulnerability Findings]
    H --> B
    B <--> I[LM Studio - Mistral 7B]
```

## Technology Stack

| Component | Technology |
|---|---|
| Frontend | React 18 and Vite 8 |
| Backend | Python and FastAPI |
| Reconnaissance | Nmap |
| Vulnerability Intelligence | NVD API 2.0 |
| Applicability Engine | CPE |
| Local LLM Server | LM Studio |
| AI Model | Mistral 7B Instruct |

## Requirements

- Ubuntu Linux or compatible Linux environment.
- Python 3.12.
- Node.js compatible with Vite 8.
- Nmap installed.
- Explicitly authorized laboratory targets.
- Restricted Nmap sudo permissions for OS detection.
- LM Studio with Mistral 7B Instruct.
- Optional NVD API key.

## Backend Installation

```bash
python3 -m venv backend/.venv
source backend/.venv/bin/activate
python -m pip install -r backend/requirements.txt
```

Configure NVD_API_KEY and RECON_ALLOWED_TARGETS in the shell
environment before starting FastAPI.

Nmap requires restricted sudo authorization for each approved
target using the exact command defined in scan_manager.py.

Do not run the complete backend as root.

```bash
uvicorn main:app --app-dir backend --host 127.0.0.1 --port 8000
```

## Frontend Installation

```bash
npm ci
npm run dev
```

Open http://localhost:5173 in your browser.

## Security Considerations

ReconHub AI is designed for authorized security assessments
and controlled laboratory environments.

A CPE match indicates potential applicability, not confirmed
exploitation or compromise.

AI-generated recommendations must be reviewed by a qualified
security professional before implementation.

API keys and real scan results are not included in this repository.

## Project Status

Early development - Alpha.

## Roadmap

- Improved vulnerability correlation.
- Automated testing.
- Multi-agent defensive analysis.
- Security reporting.
- Containerized deployment.
- Public interactive demo.

