# OmniRE Malware Analyzer Backend (Option A — Offline)

Runs locally with **no API keys** and **no external uploads**:
- **YARA Rule Engine** (`POST /api/v1/scan/yara`) — real rules compiled from `rules/`
- **PE / ELF / Script Heuristics** (`POST /api/v1/scan/signatures`) — powered by `pefile` and `pyelftools`
- **Unified Analysis + Risk Score** (`POST /api/v1/scan/analyze`)
- **Health Check** (`GET /api/v1/health`)
- **Hot-reload YARA rules** (`POST /api/v1/rules/reload`)

## Setup & Run (Python 3.11+ recommended)

### macOS / Linux
```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

### Windows (PowerShell)
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

### Connect the Frontend
In the repository root, copy `.env.example` to `.env` and set:
```env
VITE_API_BASE_URL=http://localhost:8000
```
Then run `npm install && npm run dev` in a second terminal.

Interactive API docs: `http://localhost:8000/docs`
