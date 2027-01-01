# OmniRE — Reverse Engineering Workbench

**Reverse engineer anything, automatically.**  
*Automate the first pass. You keep the judgment.*

Unified local Reverse Engineering Workbench built with **React + Vite** (frontend) and **FastAPI + YARA + Capstone + Unicorn** (offline Python backend). Every hash, header, mitigation flag, entropy bin, YARA match, instruction, CFG edge, and emulation trace is computed directly from real bytes — **zero fake data, zero cloud uploads, zero login**.

## What Works Today

### 1. File & Malware Scanner (Browser + Backend)
- **Client-side first pass (works even without backend):** `SHA-256`, `SHA-1`, `CRC-32`, magic-byte format detection, Shannon entropy chart, searchable ASCII strings (`TOKEN`, `URL`, `IPv4`, `PATH`, `EMAIL`), offset-paged hex + ASCII viewer, ELF/PE/PCAP header parsing, JSON & TXT report export.
- **Offline YARA & PE/ELF heuristics backend (`backend/`):**
  - Local YARA rule matching (`backend/rules/*.yar`) with matched offsets and byte previews.
  - Deep **ELF** inspection: entry point VA, symbol count, `RPATH/RUNPATH`, `NX` (`PT_GNU_STACK`), `PIE`, `RELRO` (`None`/`Partial`/`Full`), `Canary` hint, W+X segments, needed libraries.
  - Deep **PE** inspection: image base, entry point VA, subsystem, `ASLR`, `DEP/NX`, `CFG`, `HighEntropyVA`, `NoSEH`, `imphash`, overlay entropy, packer sections, imported DLLs, exports, and suspicious API combinations.
  - Transparent `0–100` risk score with itemized evidence.

### 2. Disassembly, Control-Flow Graph (CFG) & Safe Emulation
- **Disassembly (`POST /api/v1/disasm`, `POST /api/v1/disasm/hex`):** Real **Capstone** disassembly for `x86-64`, `x86-32`, and `ARM64` from ELF, PE, or raw hex snippets. Includes clickable **Functions & Entry Symbols**, **RIP-relative string resolution** (`.rodata`/`.rdata`/`.data`), symbol call/jump annotations, and indirect branch flags.
- **Control-Flow Graph (CFG):** Real basic blocks with BFS reachability (`ENTRY`, `RET`, `UNREACHABLE`), labeled edges (`T`, `F`, `JMP`), zoom/pan, jump back to Disassembly, and **`Emulate from 0x...`** handoff.
- **Safe Targeted Emulation (`POST /api/v1/emulate`, `POST /api/v1/emulate/hex`):** Isolated **Unicorn Engine** virtual CPU (`x86-64` / `x86-32`) with read-only mapped `.rodata/.rdata/.data`, isolated stack, syscall/interrupt trapping, step/time caps (`max 500 steps`, `2s`), decoded CPU flags (`CF`, `PF`, `ZF`, `SF`, `OF`), hex + decimal register diffs, annotated execution trace, and Memory Access Log.

### 3. Additional Views
- **Protocol Trace:** Client-side `.pcap` / `.pcapng` header and packet record parser (auto field inference planned).
- **Plugins Registry:** Local `.json` plugin manifest schema validator (runtime plugin execution planned).
- **Scan History:** Browser `localStorage` persistence (starts empty).
- **Overview & Specs:** Team OmniRE pitch deck overview and roadmap.

## Quick Start (Frontend + Backend)

Requires **Node.js** and **Python 3.11–3.13** *(recommended for prebuilt `yara-python`, `capstone`, and `unicorn` wheels)*.

### Terminal 1 — Start the Python Backend (`http://localhost:8000`)

**macOS / Linux:**
```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

**Windows (PowerShell):**
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

Verify health: open `http://localhost:8000/api/v1/health` (or interactive API docs at `http://localhost:8000/docs`).

### Terminal 2 — Start the Frontend (`http://localhost:5173`)

Copy `.env.example` to `.env` (make sure `VITE_API_BASE_URL=http://localhost:8000` is set), then run:
```bash
npm install
npm run dev
```

Open **http://localhost:5173/** — the top-right status badge should turn green (**`API Connected`**).

> **Note:** GitHub Pages hosts the static frontend only (browser-side Local Triage Mode). Clone and run locally using the steps above to enable YARA, heuristics, disassembly, CFG, and emulation.

## Backend API Endpoints

| Engine | Endpoint | Status |
| --- | --- | --- |
| Health & Engine Status | `GET /api/v1/health` | Active |
| Combined Malware Triage | `POST /api/v1/scan/analyze` | Active (Offline) |
| YARA Rule Scanner | `POST /api/v1/scan/yara` | Active (Local) |
| PE / ELF / File Heuristics | `POST /api/v1/scan/signatures` | Active (Local) |
| Reload YARA Rules | `POST /api/v1/rules/reload` | Active |
| Disassembler & CFG | `POST /api/v1/disasm`, `POST /api/v1/disasm/hex` | Active (Capstone) |
| Targeted Emulation | `POST /api/v1/emulate`, `POST /api/v1/emulate/hex` | Active (Unicorn) |
| Cloud AV / Protocol Inference / AI | Planned | Pending |

## Team OmniRE

Presented by Shrushti Jogi, Pratiksha Gitte, Abhay Kate, Rohit Shinde, and Rajkanya Kalwarkar.

Target license: GPLv2 (check all dependencies before distribution).
