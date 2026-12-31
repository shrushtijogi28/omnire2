# OmniRE Frontend

**Reverse engineer anything, automatically.**  
*Automate the first pass. You keep the judgment.*

Frontend web application for **OmniRE**, built with React, Vite, and Vanilla CSS based on the Team OmniRE pitch deck. This release runs completely locally in the browser with **zero fake or dummy data** — every hash, format signature, header field, entropy bin, string, and hex byte is computed directly from files you upload.

## Implemented Features (Frontend / Client-Side)

- **File & Software Scanner (`File Scanner`)**
  - Drag-and-drop or browse to upload any file or software package locally
  - Cryptographic digests computed via Web Crypto API & pure JS (`SHA-256`, `SHA-1`, `CRC-32`)
  - Deterministic magic-byte format detection (`ELF`, `PE/MZ`, `Mach-O`, `WASM`, `DEX`, `ZIP/APK/JAR/DOCX/XLSX/PPTX`, `GZIP`, `BZIP2`, `XZ`, `7z`, `RAR`, `PDF`, `SQLite`, `PCAP/PCAPNG`, scripts, media, text)
  - Real `ELF32/64`, `PE32/PE32+`, and `libpcap/PCAPNG` header and section parsing (including per-section Shannon entropy)
  - Interactive regional Shannon entropy SVG chart with hover tooltips and `7.0` packed/compressed reference threshold
  - Searchable and filterable printable ASCII string extraction (`TOKEN`, `URL`, `IPv4`, `PATH`, `EMAIL`) with byte offsets
  - Interactive offset-paged hex + ASCII viewer with jump-to-offset
  - Export real analysis reports as JSON or plain-text summary (`.txt`)
- **Disassembly & CFG** — `x86-64` MVP workspace ready for backend integration
- **Protocol Trace** — Real client-side `.pcap` / `.pcapng` header and packet record parser
- **Plugins** — Local `.json` plugin manifest schema validator (no pre-loaded fake plugins)
- **Scan History** — Real session persistence in browser `localStorage` (starts empty)
- **Overview & Specs** — Pitch deck overview (Problem, Idea pipeline, Demo Plan, Use Cases, Risks & Mitigations, Team)

## Backend Integration (Pending)

No malware verdicts, YARA results, disassembly, emulation, protocol inference, or AI summaries are faked. Configure `VITE_API_BASE_URL` when your backend server is ready (see `.env.example` and `src/engine/apiConfig.js`):

| Engine | Planned Endpoint |
| --- | --- |
| Signature & Malware Engine | `/api/v1/scan/signatures` |
| YARA Rule Scanner | `/api/v1/scan/yara` |
| Dynamic Sandbox & Emulator | `/api/v1/emulate` |
| Disassembler & CFG | `/api/v1/disasm` |
| Protocol Field Inference | `/api/v1/protocol/infer` |
| AI-Assisted Triage | `/api/v1/ai/summarize` |

## Getting Started

```bash
npm install
npm run dev
```

To build for production:

```bash
npm run build
```

## Team OmniRE

Presented by Shrushti Jogi, Pratiksha Gitte, Abhay Kate, Rohit Shinde, and Rajkanya Kalwarkar.

Target license: GPLv2 (check all dependencies before distribution).
