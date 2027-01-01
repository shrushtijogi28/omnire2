"""OmniRE Malware Analyzer Backend API (Option A: Offline YARA + PE/ELF Heuristics)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware

from app.heuristics import engine_capabilities, run_heuristics
from app.scorer import compute_verdict
from app.yara_engine import YaraEngine

MAX_UPLOAD_BYTES = 50 * 1024 * 1024  # 50 MB safety cap

app = FastAPI(
    title="OmniRE Malware Analyzer API",
    version="0.1.0",
    description="Offline YARA rule scanning and deterministic PE/ELF/file heuristics for OmniRE.",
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
    caps = engine_capabilities()
    return {
        "status": "ok",
        "mode": "offline_static",
        "version": "0.1.0",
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
                "pefile": caps["pefile"],
                "pyelftools": caps["pyelftools"],
            },
            "av_signatures": {
                "active": False,
                "note": "ClamAV / cloud reputation not configured (Option A offline mode).",
            },
            "sandbox": {"active": False},
            "disasm": {"active": False},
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
