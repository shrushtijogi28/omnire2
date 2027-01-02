"""OmniRE Malware Analyzer, Disassembler, CFG & Targeted Emulation API."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from app.disasm_engine import (
    DEFAULT_MAX_INSTRUCTIONS,
    disasm_capabilities,
    disassemble_bytes,
    parse_hex_string,
)
from app.emulate_engine import (
    DEFAULT_MAX_STEPS,
    emulate_bytes,
    emulate_capabilities,
)
from app.heuristics import engine_capabilities, run_heuristics
from app.scorer import compute_verdict
from app.yara_engine import YaraEngine

MAX_UPLOAD_BYTES = 50 * 1024 * 1024  # 50 MB safety cap

app = FastAPI(
    title="OmniRE Analysis API",
    version="0.3.0",
    description="Offline YARA rule scanning, PE/ELF heuristics, Capstone disassembly, CFG generation, and isolated Unicorn emulation.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:4173",
        "http://127.0.0.1:4173",
    ],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

yara_engine = YaraEngine()


class HexDisasmRequest(BaseModel):
    hex: str = Field(..., description="Hexadecimal machine code bytes (spaces/0x allowed)")
    arch: str = Field(default="x86-64")
    base_addr: str = Field(default="0x401000")
    max_instructions: int = Field(default=DEFAULT_MAX_INSTRUCTIONS, ge=1, le=1500)


class HexEmulateRequest(BaseModel):
    hex: str = Field(..., description="Hexadecimal machine code bytes (spaces/0x allowed)")
    arch: str = Field(default="x86-64")
    base_addr: str = Field(default="0x401000")
    start_addr: str | None = Field(default=None)
    max_steps: int = Field(default=DEFAULT_MAX_STEPS, ge=1, le=500)
    registers: dict[str, Any] = Field(default_factory=dict)


def _parse_int_field(val: str | None, default: int) -> int:
    if not val:
        return default
    text = val.strip().lower()
    return int(text, 16) if text.startswith("0x") else int(text, 10)


async def _read_upload(file: UploadFile) -> tuple[str, bytes]:
    filename = file.filename or "unnamed_sample"
    data = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"File exceeds the {MAX_UPLOAD_BYTES // (1024 * 1024)} MB local scan limit.",
        )
    return filename, data


@app.get("/api/v1/health")
def health() -> dict[str, Any]:
    yara_status = yara_engine.status()
    heur_caps = engine_capabilities()
    disasm_caps = disasm_capabilities()
    emu_caps = emulate_capabilities()
    return {
        "status": "ok",
        "mode": "offline_static",
        "version": "0.3.0",
        "max_upload_mb": MAX_UPLOAD_BYTES // (1024 * 1024),
        "engines": {
            "yara": {
                "active": yara_status["ready"],
                "version": yara_status["version"],
                "rule_file_count": yara_status["rule_file_count"],
                "rule_files": yara_status["rule_files"],
                "error": yara_status["error"],
            },
            "heuristics": {
                "active": True,
                "pefile": heur_caps["pefile"],
                "pyelftools": heur_caps["pyelftools"],
            },
            "disasm": disasm_caps,
            "sandbox": emu_caps,
            "av_signatures": {
                "active": False,
                "note": "ClamAV / cloud reputation not configured (Option A offline mode).",
            },
            "protocol": {"active": False},
            "ai_triage": {"active": False},
        },
    }


@app.post("/api/v1/rules/reload")
def reload_rules() -> dict[str, Any]:
    yara_engine.reload()
    return yara_engine.status()


@app.post("/api/v1/scan/yara")
async def scan_yara(file: UploadFile = File(...)) -> dict[str, Any]:
    filename, data = await _read_upload(file)
    result = yara_engine.scan_bytes(data)
    return {
        "filename": filename,
        "size": len(data),
        "scanned_at": datetime.now(tz=timezone.utc).isoformat(),
        **result,
    }


@app.post("/api/v1/scan/signatures")
async def scan_signatures(file: UploadFile = File(...)) -> dict[str, Any]:
    filename, data = await _read_upload(file)
    heuristics = run_heuristics(filename, data)
    return {
        "filename": filename,
        "size": len(data),
        "scanned_at": datetime.now(tz=timezone.utc).isoformat(),
        "provider": "offline_heuristics",
        **heuristics,
    }


@app.post("/api/v1/scan/analyze")
async def scan_analyze(file: UploadFile = File(...)) -> dict[str, Any]:
    filename, data = await _read_upload(file)
    yara_result = yara_engine.scan_bytes(data)
    heuristics_result = run_heuristics(filename, data)
    verdict = compute_verdict(yara_result, heuristics_result)
    return {
        "filename": filename,
        "size": len(data),
        "scanned_at": datetime.now(tz=timezone.utc).isoformat(),
        "verdict": verdict,
        "yara": yara_result,
        "heuristics": heuristics_result,
    }


@app.post("/api/v1/disasm")
async def disasm_file(
    file: UploadFile = File(...),
    mode: str = Form("auto"),
    arch: str = Form("x86-64"),
    base_addr: str = Form("0x401000"),
    offset: str | None = Form(None),
    start_addr: str | None = Form(None),
    max_instructions: int = Form(DEFAULT_MAX_INSTRUCTIONS),
) -> dict[str, Any]:
    filename, data = await _read_upload(file)
    try:
        parsed_base = _parse_int_field(base_addr, 0x401000)
        parsed_offset = _parse_int_field(offset, 0) if offset is not None and offset.strip() != "" else None
        parsed_start = _parse_int_field(start_addr, 0) if start_addr is not None and start_addr.strip() != "" else None
        result = disassemble_bytes(
            data,
            filename=filename,
            mode=mode,
            arch=arch,
            base_addr=parsed_base,
            offset=parsed_offset,
            start_addr=parsed_start,
            max_instructions=max_instructions,
        )
        return {
            "analyzed_at": datetime.now(tz=timezone.utc).isoformat(),
            **result,
        }
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.post("/api/v1/disasm/hex")
async def disasm_hex(payload: HexDisasmRequest) -> dict[str, Any]:
    try:
        raw_bytes = parse_hex_string(payload.hex)
        parsed_base = _parse_int_field(payload.base_addr, 0x401000)
        result = disassemble_bytes(
            raw_bytes,
            filename="hex_snippet.bin",
            mode="raw",
            arch=payload.arch,
            base_addr=parsed_base,
            max_instructions=payload.max_instructions,
        )
        return {
            "analyzed_at": datetime.now(tz=timezone.utc).isoformat(),
            "byte_length": len(raw_bytes),
            **result,
        }
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.post("/api/v1/emulate")
async def emulate_file(
    file: UploadFile = File(...),
    mode: str = Form("auto"),
    arch: str = Form("x86-64"),
    base_addr: str = Form("0x401000"),
    start_addr: str | None = Form(None),
    max_steps: int = Form(DEFAULT_MAX_STEPS),
    registers: str = Form("{}"),
) -> dict[str, Any]:
    filename, data = await _read_upload(file)
    try:
        parsed_base = _parse_int_field(base_addr, 0x401000)
        parsed_start = _parse_int_field(start_addr, 0) if start_addr and start_addr.strip() else None
        parsed_regs = json.loads(registers) if registers.strip() else {}
        if not isinstance(parsed_regs, dict):
            raise ValueError("registers must be a JSON object.")
        result = emulate_bytes(
            data,
            filename=filename,
            mode=mode,
            arch=arch,
            base_addr=parsed_base,
            start_addr=parsed_start,
            max_steps=max_steps,
            initial_regs=parsed_regs,
        )
        return {
            "emulated_at": datetime.now(tz=timezone.utc).isoformat(),
            **result,
        }
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.post("/api/v1/emulate/hex")
async def emulate_hex(payload: HexEmulateRequest) -> dict[str, Any]:
    try:
        raw_bytes = parse_hex_string(payload.hex)
        parsed_base = _parse_int_field(payload.base_addr, 0x401000)
        parsed_start = _parse_int_field(payload.start_addr, 0) if payload.start_addr and payload.start_addr.strip() else None
        result = emulate_bytes(
            raw_bytes,
            filename="hex_snippet.bin",
            mode="raw",
            arch=payload.arch,
            base_addr=parsed_base,
            start_addr=parsed_start,
            max_steps=payload.max_steps,
            initial_regs=payload.registers,
        )
        return {
            "emulated_at": datetime.now(tz=timezone.utc).isoformat(),
            **result,
        }
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


# Single-URL deployment: when the built React frontend (dist/) exists alongside backend/,
# FastAPI serves both the web UI and all /api/v1/* endpoints from the exact same origin.
FRONTEND_DIST = Path(__file__).resolve().parents[2] / "dist"
if FRONTEND_DIST.is_dir():
    _dist_root = FRONTEND_DIST.resolve()

    @app.get("/{full_path:path}", include_in_schema=False)
    def serve_spa(full_path: str) -> FileResponse:
        if full_path == "api" or full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="API endpoint not found.")
        if full_path:
            target = (_dist_root / full_path).resolve()
            if target.is_file() and _dist_root in target.parents:
                return FileResponse(target)
        return FileResponse(_dist_root / "index.html")

