# OmniRE Analysis Backend (Offline)

Runs locally with **no API keys** and **no external uploads**:
- **YARA Rule Engine** (`POST /api/v1/scan/yara`) — real rules compiled from `rules/`
- **PE / ELF / Script Heuristics** (`POST /api/v1/scan/signatures`) — `pefile` + `pyelftools` (mitigations, imports, exports, `imphash`, RWX, overlays)
- **Unified Malware Analysis + Risk Score** (`POST /api/v1/scan/analyze`)
- **Disassembly & CFG** (`POST /api/v1/disasm`, `POST /api/v1/disasm/hex`) — `capstone` (`x86-64`, `x86-32`, `arm64`) with symbols, RIP-relative string annotations, reachability & indirect branches
- **Safe Targeted Emulation** (`POST /api/v1/emulate`, `POST /api/v1/emulate/hex`) — isolated `unicorn` virtual CPU (`x86-64`, `x86-32`) with read-only data mapping, decoded CPU flags, memory access log, and syscall trapping
- **Health Check** (`GET /api/v1/health`)
- **Hot-reload YARA rules** (`POST /api/v1/rules/reload`)

## Setup & Run (Python 3.11–3.13 recommended)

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

> **Note:** `backend/rules/eicar_test.yar` contains the harmless standard EICAR antivirus test string. Strict Windows Defender settings may occasionally warn on that single file.

Interactive API docs: `http://localhost:8000/docs`
