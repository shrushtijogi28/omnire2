"""OmniRE local YARA rule compilation and scanning engine."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

logger = logging.getLogger("omnire.yara")

try:
    import yara  # type: ignore
    YARA_AVAILABLE = True
    YARA_VERSION = getattr(yara, "__version__", "unknown")
except Exception as exc:  # pragma: no cover - surfaced in health endpoint
    yara = None
    YARA_AVAILABLE = False
    YARA_VERSION = None
    logger.warning("yara-python not available: %s", exc)

RULES_DIR = Path(__file__).resolve().parent.parent / "rules"
MAX_STRING_MATCHES_PER_RULE = 8
MAX_MATCH_PREVIEW_BYTES = 48


class YaraEngine:
    """Loads, compiles, caches, and executes real YARA rules from backend/rules."""

    def __init__(self, rules_dir: Path = RULES_DIR) -> None:
        self.rules_dir = rules_dir
        self._compiled: Any = None
        self.rule_files: list[str] = []
        self.compile_error: str | None = None
        self.reload()

    def reload(self) -> None:
        self.rule_files = []
        self.compile_error = None
        self._compiled = None

        if not YARA_AVAILABLE:
            self.compile_error = "yara-python is not installed in the backend environment."
            return

        if not self.rules_dir.exists():
            self.compile_error = f"Rules directory not found: {self.rules_dir}"
            return

        files = sorted(
            p for p in self.rules_dir.rglob("*")
            if p.is_file() and p.suffix.lower() in {".yar", ".yara"}
        )
        if not files:
            self.compile_error = f"No .yar/.yara files found in {self.rules_dir}"
            return

        filepaths = {p.stem: str(p) for p in files}
        try:
            self._compiled = yara.compile(filepaths=filepaths)
            self.rule_files = [str(p.relative_to(self.rules_dir)) for p in files]
        except Exception as exc:
            self.compile_error = str(exc)
            logger.exception("Failed to compile YARA rules")

    @property
    def ready(self) -> bool:
        return self._compiled is not None

    def status(self) -> dict[str, Any]:
        return {
            "available": YARA_AVAILABLE,
            "ready": self.ready,
            "version": YARA_VERSION,
            "rules_dir": str(self.rules_dir),
            "rule_files": self.rule_files,
            "rule_file_count": len(self.rule_files),
            "error": self.compile_error,
        }

    def scan_bytes(self, data: bytes, timeout: int = 15) -> dict[str, Any]:
        if not YARA_AVAILABLE:
            return {
                "engine": "yara",
                "status": "unavailable",
                "error": "yara-python is not installed.",
                "matches": [],
                "match_count": 0,
                "rules_loaded": 0,
            }

        if self._compiled is None:
            return {
                "engine": "yara",
                "status": "error",
                "error": self.compile_error or "YARA rules are not compiled.",
                "matches": [],
                "match_count": 0,
                "rules_loaded": 0,
            }

        try:
            raw_matches = self._compiled.match(data=data, timeout=timeout)
        except Exception as exc:
            return {
                "engine": "yara",
                "status": "error",
                "error": str(exc),
                "matches": [],
                "match_count": 0,
                "rules_loaded": len(self.rule_files),
            }

        formatted: list[dict[str, Any]] = []
        for m in raw_matches:
            meta = dict(m.meta) if m.meta else {}
            severity = str(meta.get("severity", "medium")).lower()
            if severity not in {"critical", "high", "medium", "low", "info"}:
                severity = "medium"

            string_hits: list[dict[str, Any]] = []
            for s in m.strings:
                identifier = getattr(s, "identifier", "")
                instances = getattr(s, "instances", [])
                for inst in instances:
                    if len(string_hits) >= MAX_STRING_MATCHES_PER_RULE:
                        break
                    matched_bytes = getattr(inst, "matched_data", b"") or b""
                    offset = int(getattr(inst, "offset", 0))
                    clipped = matched_bytes[:MAX_MATCH_PREVIEW_BYTES]
                    preview = "".join(chr(b) if 32 <= b <= 126 else "." for b in clipped)
                    string_hits.append({
                        "identifier": identifier,
                        "offset": f"0x{offset:08X}",
                        "length": len(matched_bytes),
                        "preview": preview,
                    })
                if len(string_hits) >= MAX_STRING_MATCHES_PER_RULE:
                    break

            formatted.append({
                "rule": m.rule,
                "namespace": m.namespace,
                "tags": list(m.tags),
                "severity": severity,
                "category": str(meta.get("category", "General")),
                "description": str(meta.get("description", "Matched local YARA rule.")),
                "strings": string_hits,
            })

        # Sort highest severity first
        rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        formatted.sort(key=lambda item: (rank.get(item["severity"], 5), item["rule"]))

        return {
            "engine": "yara",
            "status": "ok",
            "rules_loaded": len(self.rule_files),
            "rule_files": self.rule_files,
            "match_count": len(formatted),
            "matches": formatted,
        }
