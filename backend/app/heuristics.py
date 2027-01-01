"""Deterministic offline PE, ELF, and file-level static heuristics engine.

Every finding is derived directly from real bytes in the uploaded file using
pefile, pyelftools, Shannon entropy, magic-byte signatures, and API tables.
Zero synthetic or mock data.
"""

from __future__ import annotations

import hashlib
import io
import math
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    import pefile  # type: ignore
    PEFILE_AVAILABLE = True
except Exception:
    pefile = None
    PEFILE_AVAILABLE = False

try:
    from elftools.elf.elffile import ELFFile  # type: ignore
    from elftools.elf.sections import SymbolTableSection  # type: ignore
    PYELFTOOLS_AVAILABLE = True
except Exception:
    ELFFile = None
    SymbolTableSection = None
    PYELFTOOLS_AVAILABLE = False

# Real Windows API capability groups for PE import triage
SUSPICIOUS_API_GROUPS: dict[str, dict[str, Any]] = {
    "Process Injection / Memory": {
        "severity": "high",
        "apis": {
            "VirtualAllocEx",
            "WriteProcessMemory",
            "ReadProcessMemory",
            "CreateRemoteThread",
            "CreateRemoteThreadEx",
            "NtCreateThreadEx",
            "QueueUserAPC",
            "SetThreadContext",
            "ResumeThread",
            "NtUnmapViewOfSection",
            "RtlMoveMemory",
        },
    },
    "Dynamic API Resolution": {
        "severity": "low",
        "apis": {
            "GetProcAddress",
            "LoadLibraryA",
            "LoadLibraryW",
            "LoadLibraryExA",
            "LoadLibraryExW",
            "LdrLoadDll",
        },
    },
    "Anti-Debug / Evasion": {
        "severity": "medium",
        "apis": {
            "IsDebuggerPresent",
            "CheckRemoteDebuggerPresent",
            "NtQueryInformationProcess",
            "OutputDebugStringA",
            "OutputDebugStringW",
            "GetTickCount",
            "QueryPerformanceCounter",
        },
    },
    "Persistence / Registry": {
        "severity": "medium",
        "apis": {
            "RegSetValueExA",
            "RegSetValueExW",
            "RegCreateKeyExA",
            "RegCreateKeyExW",
            "CreateServiceA",
            "CreateServiceW",
            "StartServiceA",
            "StartServiceW",
        },
    },
    "Network / Download": {
        "severity": "medium",
        "apis": {
            "InternetOpenA",
            "InternetOpenW",
            "InternetOpenUrlA",
            "InternetOpenUrlW",
            "URLDownloadToFileA",
            "URLDownloadToFileW",
            "HttpSendRequestA",
            "HttpSendRequestW",
            "WinHttpOpen",
            "WSAStartup",
            "connect",
            "send",
            "recv",
        },
    },
    "Execution / Shell": {
        "severity": "medium",
        "apis": {
            "ShellExecuteA",
            "ShellExecuteW",
            "WinExec",
            "CreateProcessA",
            "CreateProcessW",
            "system",
            "popen",
        },
    },
    "Keylogging / Capture": {
        "severity": "high",
        "apis": {
            "SetWindowsHookExA",
            "SetWindowsHookExW",
            "GetAsyncKeyState",
            "GetKeyState",
            "BitBlt",
        },
    },
    "Crypto / Ransomware Indicators": {
        "severity": "low",
        "apis": {
            "CryptEncrypt",
            "CryptDecrypt",
            "CryptGenKey",
            "CryptAcquireContextA",
            "CryptAcquireContextW",
            "BCryptEncrypt",
        },
    },
}

KNOWN_PACKER_SECTIONS = {
    "upx0", "upx1", "upx2", ".upx", "aspack", ".adata", ".aspack",
    ".nsp0", ".nsp1", ".mpress1", ".mpress2", "petite", ".petite",
    ".themida", "themida", ".vmp0", ".vmp1", ".enigma1", ".enigma2",
    "mew", ".perplex", ".rlpack",
}

EXECUTABLE_EXTENSIONS = {
    ".exe", ".dll", ".sys", ".scr", ".com", ".bat", ".cmd", ".ps1",
    ".vbs", ".js", ".jse", ".hta", ".msi", ".elf", ".so", ".dylib",
    ".bin", ".sh", ".app", ".jar", ".apk",
}

NON_EXEC_DISGUISE_EXTENSIONS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".txt", ".csv", ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".mp3", ".mp4", ".zip",
}

# Known magic prefixes for mismatch detection
MAGIC_MAP = [
    (b"\x4d\x5a", "PE/MZ Executable", True),
    (b"\x7fELF", "ELF Binary", True),
    (b"\xfe\xed\xfa\xce", "Mach-O 32-bit", True),
    (b"\xce\xfa\xed\xfe", "Mach-O 32-bit (LE)", True),
    (b"\xfe\xed\xfa\xcf", "Mach-O 64-bit", True),
    (b"\xcf\xfa\xed\xfe", "Mach-O 64-bit (LE)", True),
    (b"\x00asm", "WebAssembly Module", True),
    (b"dex\n", "Android DEX", True),
    (b"%PDF-", "PDF Document", False),
    (b"PK\x03\x04", "ZIP / Office / APK Archive", False),
    (b"\x89PNG\r\n\x1a\n", "PNG Image", False),
    (b"\xff\xd8\xff", "JPEG Image", False),
    (b"\x1f\x8b\x08", "GZIP Archive", False),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip Archive", False),
    (b"\xd4\xc3\xb2\xa1", "PCAP Capture", False),
    (b"\xa1\xb2\xc3\xd4", "PCAP Capture", False),
    (b"\x0a\x0d\x0d\x0a", "PCAPNG Capture", False),
]


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    ent = -sum((c / length) * math.log2(c / length) for c in counts.values())
    return round(ent, 3)


def compute_hashes(data: bytes) -> dict[str, str]:
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def detect_magic(data: bytes) -> tuple[str, bool]:
    for prefix, label, is_exec in MAGIC_MAP:
        if data.startswith(prefix):
            return label, is_exec
    return "Unknown / Raw", False


def _add_finding(
    findings: list[dict[str, Any]],
    *,
    code: str,
    title: str,
    detail: str,
    severity: str,
    category: str,
    points: int,
) -> None:
    findings.append({
        "code": code,
        "title": title,
        "detail": detail,
        "severity": severity,
        "category": category,
        "points": points,
    })


def _analyze_pe(data: bytes, findings: list[dict[str, Any]]) -> dict[str, Any] | None:
    if not PEFILE_AVAILABLE or not data.startswith(b"MZ"):
        return None

    try:
        pe = pefile.PE(data=data, fast_load=False)
    except Exception:
        return None

    try:
        result: dict[str, Any] = {
            "kind": "PE",
            "imphash": None,
            "compiled_at": None,
            "subsystem": None,
            "section_count": len(pe.sections),
            "imports_count": 0,
            "suspicious_imports": [],
            "rwx_sections": [],
            "high_entropy_sections": [],
            "packer_sections": [],
            "overlay_size": 0,
            "signed_security_dir": False,
        }

        try:
            result["imphash"] = pe.get_imphash()
        except Exception:
            pass

        # Compile timestamp anomaly check
        ts = getattr(pe.FILE_HEADER, "TimeDateStamp", 0)
        if ts:
            dt = datetime.fromtimestamp(ts, tz=timezone.utc)
            result["compiled_at"] = dt.strftime("%Y-%m-%d %H:%M:%S UTC")
            now_year = datetime.now(tz=timezone.utc).year
            if dt.year < 2000 or dt.year > now_year + 1:
                _add_finding(
                    findings,
                    code="PE_ANOMALOUS_TIMESTAMP",
                    title="Anomalous PE compile timestamp",
                    detail=f"Header timestamp decodes to {result['compiled_at']}, which may indicate timestomping or a synthetic build.",
                    severity="low",
                    category="PE Header",
                    points=8,
                )

        # Digital signature directory presence (note: presence ≠ verified chain)
        sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
        result["signed_security_dir"] = bool(sec_dir.VirtualAddress and sec_dir.Size)

        # Overlay check
        overlay_offset = pe.get_overlay_data_start_offset()
        if overlay_offset is not None and overlay_offset < len(data):
            overlay_size = len(data) - overlay_offset
            result["overlay_size"] = overlay_size
            overlay_entropy = shannon_entropy(data[overlay_offset:])
            if overlay_size >= 10240 and overlay_entropy >= 7.2:
                _add_finding(
                    findings,
                    code="PE_HIGH_ENTROPY_OVERLAY",
                    title="Large high-entropy PE overlay",
                    detail=f"Appended {overlay_size:,} bytes after the last PE section (entropy {overlay_entropy:.3f} bits/byte), which can conceal payloads or installers.",
                    severity="medium",
                    category="PE Structure",
                    points=15,
                )

        # Section inspections
        for sec in pe.sections:
            raw_name = sec.Name.decode("utf-8", errors="ignore").strip("\x00").strip()
            sec_lower = raw_name.lower()
            chars = sec.Characteristics
            is_r = bool(chars & 0x40000000)
            is_w = bool(chars & 0x80000000)
            is_x = bool(chars & 0x20000000)
            sec_data = sec.get_data() or b""
            sec_ent = shannon_entropy(sec_data)

            if is_w and is_x:
                result["rwx_sections"].append(raw_name or "<unnamed>")
                _add_finding(
                    findings,
                    code="PE_RWX_SECTION",
                    title=f"Writable & executable section ({raw_name or '<unnamed>'})",
                    detail="Section allows both write and execute permissions (W+X), commonly used by packers, JIT engines, or self-modifying code.",
                    severity="medium",
                    category="PE Structure",
                    points=18 if is_r else 15,
                )

            if sec_lower in KNOWN_PACKER_SECTIONS:
                result["packer_sections"].append(raw_name)
                _add_finding(
                    findings,
                    code="PE_PACKER_SECTION",
                    title=f"Known packer section name ({raw_name})",
                    detail=f"Section '{raw_name}' matches a known executable packer/protector convention.",
                    severity="medium",
                    category="Packer",
                    points=18,
                )

            if len(sec_data) >= 512 and sec_ent >= 7.2:
                result["high_entropy_sections"].append({"name": raw_name, "entropy": sec_ent})
                if is_x or sec_ent >= 7.6:
                    _add_finding(
                        findings,
                        code="PE_HIGH_ENTROPY_SECTION",
                        title=f"High-entropy section ({raw_name or '<unnamed>'})",
                        detail=f"Entropy is {sec_ent:.3f} bits/byte across {len(sec_data):,} bytes — often indicates compression, encryption, or packing.",
                        severity="medium",
                        category="Entropy",
                        points=12,
                    )

        # Imports analysis
        imported_apis: set[str] = set()
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                for imp in entry.imports:
                    if imp.name:
                        try:
                            imported_apis.add(imp.name.decode("utf-8", errors="ignore"))
                        except Exception:
                            pass
        result["imports_count"] = len(imported_apis)

        matched_groups: list[dict[str, Any]] = []
        for group_name, spec in SUSPICIOUS_API_GROUPS.items():
            hits = sorted(imported_apis & spec["apis"])
            if hits:
                matched_groups.append({
                    "group": group_name,
                    "severity": spec["severity"],
                    "apis": hits,
                })
        result["suspicious_imports"] = matched_groups

        # High-signal API combination checks
        inj_apis = imported_apis & SUSPICIOUS_API_GROUPS["Process Injection / Memory"]["apis"]
        if len(inj_apis) >= 2:
            _add_finding(
                findings,
                code="PE_INJECTION_API_COMBO",
                title="Process injection API combination",
                detail=f"Imports multiple memory/thread manipulation APIs: {', '.join(sorted(inj_apis)[:6])}.",
                severity="high",
                category="PE Imports",
                points=30,
            )

        keylog_apis = imported_apis & SUSPICIOUS_API_GROUPS["Keylogging / Capture"]["apis"]
        if keylog_apis:
            _add_finding(
                findings,
                code="PE_CAPTURE_APIS",
                title="Input hook or screen capture imports",
                detail=f"Imports: {', '.join(sorted(keylog_apis))}.",
                severity="medium",
                category="PE Imports",
                points=15,
            )

        persist_apis = imported_apis & SUSPICIOUS_API_GROUPS["Persistence / Registry"]["apis"]
        net_apis = imported_apis & SUSPICIOUS_API_GROUPS["Network / Download"]["apis"]
        if persist_apis and net_apis:
            _add_finding(
                findings,
                code="PE_PERSIST_NET_COMBO",
                title="Persistence + network API combination",
                detail=f"Combines registry/service APIs ({', '.join(sorted(persist_apis)[:3])}) with network APIs ({', '.join(sorted(net_apis)[:3])}).",
                severity="medium",
                category="PE Imports",
                points=18,
            )

        if result["imports_count"] == 0:
            _add_finding(
                findings,
                code="PE_NO_IMPORTS",
                title="Zero static imports listed",
                detail="PE has no standard import table entries — common in packed, shellcode-stub, or manually resolved binaries.",
                severity="low",
                category="PE Imports",
                points=10,
            )

        return result
    finally:
        pe.close()


def _analyze_elf(data: bytes, findings: list[dict[str, Any]]) -> dict[str, Any] | None:
    if not PYELFTOOLS_AVAILABLE or not data.startswith(b"\x7fELF"):
        return None

    try:
        elf = ELFFile(io.BytesIO(data))
    except Exception:
        return None

    rwx_segments: list[str] = []
    interpreter: str | None = None
    needed_libs: list[str] = []

    for seg in elf.iter_segments():
        stype = seg.header.p_type
        flags = seg.header.p_flags
        # PF_W = 2, PF_X = 1
        if stype == "PT_LOAD" and (flags & 0x2) and (flags & 0x1):
            rwx_segments.append(f"PT_LOAD@0x{seg.header.p_vaddr:X}")
        if stype == "PT_INTERP":
            try:
                interpreter = seg.get_interp_name()
            except Exception:
                pass
        if stype == "PT_DYNAMIC":
            try:
                for tag in seg.iter_tags():
                    if tag.entry.d_tag == "DT_NEEDED":
                        needed_libs.append(tag.needed)
            except Exception:
                pass

    if rwx_segments:
        _add_finding(
            findings,
            code="ELF_RWX_SEGMENT",
            title="Writable & executable ELF segment",
            detail=f"Found W+X loadable segment(s): {', '.join(rwx_segments[:4])}.",
            severity="medium",
            category="ELF Structure",
            points=18,
        )

    has_symtab = any(isinstance(sec, SymbolTableSection) and sec.name == ".symtab" for sec in elf.iter_sections())
    high_ent_sections: list[dict[str, Any]] = []
    for sec in elf.iter_sections():
        # SHF_WRITE = 1, SHF_EXECINSTR = 4
        if sec.data_size >= 512:
            ent = shannon_entropy(sec.data())
            if ent >= 7.3:
                high_ent_sections.append({"name": sec.name or "<unnamed>", "entropy": ent})

    if high_ent_sections:
        names = ", ".join(f"{s['name']} ({s['entropy']:.2f})" for s in high_ent_sections[:4])
        _add_finding(
            findings,
            code="ELF_HIGH_ENTROPY_SECTION",
            title="High-entropy ELF section(s)",
            detail=f"Sections ≥ 7.3 bits/byte: {names}. May indicate packing or compressed assets.",
            severity="low",
            category="Entropy",
            points=10,
        )

    return {
        "kind": "ELF",
        "arch": elf.get_machine_arch(),
        "bits": elf.elfclass,
        "stripped": not has_symtab,
        "interpreter": interpreter,
        "needed_libs": needed_libs[:20],
        "rwx_segments": rwx_segments,
        "high_entropy_sections": high_ent_sections,
    }


SCRIPT_HEURISTICS: list[tuple[str, str, str, re.Pattern[bytes], int]] = [
    (
        "SCRIPT_PS_ENCODED",
        "Encoded PowerShell execution flag",
        "Contains PowerShell -EncodedCommand / -enc style obfuscation flag.",
        re.compile(rb"(?i)powershell(?:\.exe)?[^\r\n]{0,80}\s-(?:enc|encodedcommand)\b"),
        22,
    ),
    (
        "SCRIPT_CURL_PIPE_SHELL",
        "Remote script piped to shell",
        "Pattern downloads content with curl/wget and pipes directly into sh/bash.",
        re.compile(rb"(?i)\b(?:curl|wget)\b[^\r\n|]{1,160}\|\s*(?:sudo\s+)?(?:ba)?sh\b"),
        24,
    ),
    (
        "SCRIPT_REVERSE_SHELL_DEVTCP",
        "Bash /dev/tcp socket redirection",
        "References /dev/tcp/ network device redirection commonly used in reverse shells.",
        re.compile(rb"/dev/tcp/\d{1,3}(?:\.\d{1,3}){3}/\d{1,5}"),
        30,
    ),
]


def run_heuristics(filename: str, data: bytes) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    hashes = compute_hashes(data)
    overall_entropy = shannon_entropy(data)
    magic_label, magic_is_exec = detect_magic(data)

    # Extension and disguise checks
    lower_name = Path(filename).name.lower()
    suffixes = Path(lower_name).suffixes
    ext = suffixes[-1] if suffixes else ""

    if len(suffixes) >= 2 and suffixes[-1] in EXECUTABLE_EXTENSIONS and suffixes[-2] in NON_EXEC_DISGUISE_EXTENSIONS:
        _add_finding(
            findings,
            code="DOUBLE_EXTENSION",
            title="Suspicious double extension",
            detail=f"Filename '{filename}' ends with '{''.join(suffixes[-2:])}' — disguising an executable with a document/media extension.",
            severity="high",
            category="Filename",
            points=25,
        )

    if magic_is_exec and ext in NON_EXEC_DISGUISE_EXTENSIONS:
        _add_finding(
            findings,
            code="MAGIC_EXT_MISMATCH",
            title="Executable disguised with non-executable extension",
            detail=f"Magic bytes identify this file as '{magic_label}', but its extension is '{ext}'.",
            severity="high",
            category="Format Integrity",
            points=32,
        )

    if len(data) >= 1024 and overall_entropy >= 7.5 and magic_is_exec:
        _add_finding(
            findings,
            code="HIGH_OVERALL_ENTROPY_EXEC",
            title="High overall entropy in executable",
            detail=f"Overall Shannon entropy is {overall_entropy:.3f} bits/byte — strong indicator of packing, compression, or encryption.",
            severity="medium",
            category="Entropy",
            points=14,
        )

    # Deep structured inspection
    pe_info = _analyze_pe(data, findings)
    elf_info = _analyze_elf(data, findings)

    # Script command heuristics (scan first 2 MB)
    sample = data[: 2 * 1024 * 1024]
    for code, title, detail, pattern, pts in SCRIPT_HEURISTICS:
        if pattern.search(sample):
            _add_finding(
                findings,
                code=code,
                title=title,
                detail=detail,
                severity="high" if pts >= 24 else "medium",
                category="Script Heuristic",
                points=pts,
            )

    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda f: (rank.get(f["severity"], 5), -f["points"]))

    return {
        "engine": "heuristics",
        "status": "ok",
        "pefile_available": PEFILE_AVAILABLE,
        "pyelftools_available": PYELFTOOLS_AVAILABLE,
        "hashes": hashes,
        "magic_label": magic_label,
        "magic_is_executable": magic_is_exec,
        "overall_entropy": overall_entropy,
        "findings": findings,
        "finding_count": len(findings),
        "pe_info": pe_info,
        "elf_info": elf_info,
    }


def engine_capabilities() -> dict[str, Any]:
    return {
        "pefile": PEFILE_AVAILABLE,
        "pyelftools": PYELFTOOLS_AVAILABLE,
    }
