"""OmniRE Disassembler & Control-Flow Graph (CFG) Engine.

Uses Capstone for genuine x86-64 / x86-32 / ARM64 disassembly, resolves real
symbols & RIP-relative ASCII strings from binary data sections, and builds
deterministic basic blocks with reachability, entry/exit, and edge metadata.
Zero synthetic or mock assembly.
"""

from __future__ import annotations

import io
import logging
import re
from typing import Any

logger = logging.getLogger("omnire.disasm")

try:
    import capstone  # type: ignore
    from capstone import (  # type: ignore
        CS_ARCH_ARM64,
        CS_ARCH_X86,
        CS_GRP_CALL,
        CS_GRP_INT,
        CS_GRP_JUMP,
        CS_GRP_RET,
        CS_MODE_32,
        CS_MODE_64,
        CS_MODE_ARM,
        CS_OP_IMM,
        CS_OP_MEM,
    )
    from capstone.x86 import X86_REG_RIP  # type: ignore
    CAPSTONE_AVAILABLE = True
    CAPSTONE_VERSION = getattr(capstone, "__version__", "unknown")
except Exception as exc:  # pragma: no cover
    capstone = None
    X86_REG_RIP = None
    CAPSTONE_AVAILABLE = False
    CAPSTONE_VERSION = None
    logger.warning("capstone not available: %s", exc)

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

DEFAULT_MAX_INSTRUCTIONS = 400
HARD_MAX_INSTRUCTIONS = 1500
MAX_CODE_WINDOW_BYTES = 256 * 1024  # 256 KB window around entry/target address
MAX_DATA_REGION_BYTES = 256 * 1024  # 256 KB per data section for string lookup / RO mapping
MAX_TOTAL_DATA_BYTES = 512 * 1024

SUPPORTED_ARCHES = ["x86-64", "x86-32", "arm64"]

X86_UNCOND_JUMPS = {"jmp", "ljmp", "jmpq", "jmpl"}
ARM64_UNCOND_JUMPS = {"b", "br"}


def disasm_capabilities() -> dict[str, Any]:
    return {
        "active": CAPSTONE_AVAILABLE,
        "capstone_version": CAPSTONE_VERSION,
        "supported_arches": SUPPORTED_ARCHES if CAPSTONE_AVAILABLE else [],
        "formats": ["ELF", "PE", "Raw x86-64/x86-32/ARM64"],
        "features": ["symbols", "rip_relative_strings", "cfg_reachability", "indirect_branch_detection"],
    }


def _make_disassembler(arch: str):
    if not CAPSTONE_AVAILABLE:
        raise RuntimeError("Capstone is not installed in the backend environment.")
    norm = (arch or "x86-64").lower().strip()
    if norm in {"x86-64", "x64", "amd64", "x86_64"}:
        md = capstone.Cs(CS_ARCH_X86, CS_MODE_64)
        canon = "x86-64"
    elif norm in {"x86-32", "x86", "i386", "ia32", "x86_32"}:
        md = capstone.Cs(CS_ARCH_X86, CS_MODE_32)
        canon = "x86-32"
    elif norm in {"arm64", "aarch64"}:
        md = capstone.Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        canon = "arm64"
    else:
        raise ValueError(f"Unsupported architecture '{arch}'. Choose from: {', '.join(SUPPORTED_ARCHES)}.")

    md.detail = True
    return md, canon


def _read_c_string_from_regions(regions: list[dict[str, Any]], vaddr: int, max_len: int = 48) -> str | None:
    """Resolve a real null-terminated printable ASCII string at virtual address `vaddr`."""
    for reg in regions:
        base = reg["vaddr"]
        buf = reg["bytes"]
        if base <= vaddr < base + len(buf):
            rel = vaddr - base
            out = bytearray()
            for i in range(rel, min(len(buf), rel + max_len)):
                b = buf[i]
                if b == 0:
                    break
                if 32 <= b <= 126:
                    out.append(b)
                elif b in (9, 10, 13):
                    out.extend(b" ")
                else:
                    return None
            if len(out) >= 3:
                text = out.decode("ascii", errors="ignore").strip()
                if text:
                    truncated = "…" if rel + max_len < len(buf) and buf[rel + max_len - 1] != 0 else ""
                    return f'"{text}{truncated}"'
            return None
    return None


def _extract_elf_code(
    data: bytes,
    requested_offset: int | None = None,
    requested_addr: int | None = None,
) -> dict[str, Any]:
    if not PYELFTOOLS_AVAILABLE:
        raise RuntimeError("pyelftools is required to parse ELF binaries.")

    elf = ELFFile(io.BytesIO(data))
    machine = elf.header.e_machine
    if machine == "EM_X86_64":
        arch = "x86-64"
    elif machine == "EM_386":
        arch = "x86-32"
    elif machine == "EM_AARCH64":
        arch = "arm64"
    else:
        raise ValueError(f"ELF architecture '{machine}' is outside the current MVP (x86-64, x86-32, ARM64).")

    entry = int(elf.header.e_entry or 0)
    symbols: list[dict[str, Any]] = []
    symbol_map: dict[int, str] = {}

    for sec in elf.iter_sections():
        if isinstance(sec, SymbolTableSection):
            for sym in sec.iter_symbols():
                val = int(sym.entry.st_value or 0)
                if not val or not sym.name:
                    continue
                if sym.entry.st_info.type == "STT_FUNC":
                    if val not in symbol_map:
                        symbol_map[val] = sym.name
                        symbols.append({
                            "name": sym.name,
                            "address": f"0x{val:X}",
                            "addr_int": val,
                            "size": int(sym.entry.st_size or 0),
                            "kind": "func",
                        })
                elif sym.entry.st_info.type in {"STT_OBJECT", "STT_NOTYPE"} and val not in symbol_map:
                    symbol_map[val] = sym.name

    symbols.sort(key=lambda s: (0 if s["name"] == "main" else 1 if s["name"] == "_start" else 2, s["addr_int"]))
    symbols = symbols[:120]

    # Collect executable sections & read-only data sections for annotation / emulation
    SHF_EXECINSTR = 0x4
    SHF_ALLOC = 0x2
    exec_sections = []
    data_regions: list[dict[str, Any]] = []
    total_data_bytes = 0

    for sec in elf.iter_sections():
        flags = int(sec.header.sh_flags)
        saddr = int(sec.header.sh_addr)
        if (flags & SHF_EXECINSTR) and sec.data_size > 0:
            exec_sections.append(sec)
        elif (
            (flags & SHF_ALLOC)
            and sec.header.sh_type != "SHT_NOBITS"
            and sec.data_size > 0
            and saddr > 0
            and total_data_bytes < MAX_TOTAL_DATA_BYTES
            and sec.name in {".rodata", ".data", ".data.rel.ro", ".rodata.str1.1", ".rodata.str1.8"}
        ):
            raw = sec.data()[:MAX_DATA_REGION_BYTES]
            data_regions.append({"name": sec.name, "vaddr": saddr, "bytes": raw})
            total_data_bytes += len(raw)

    target_va = requested_addr if requested_addr is not None else entry
    chosen = None
    for sec in exec_sections:
        start = int(sec.header.sh_addr)
        end = start + int(sec.data_size)
        if start <= target_va < end:
            chosen = sec
            break

    if chosen is None:
        for sec in exec_sections:
            if sec.name == ".text":
                chosen = sec
                break
    if chosen is None and exec_sections:
        chosen = exec_sections[0]
    if chosen is None:
        raise ValueError("No executable code section (SHF_EXECINSTR) found in this ELF file.")

    sec_bytes = chosen.data()
    sec_base = int(chosen.header.sh_addr)
    sec_name = chosen.name or "<exec>"

    if requested_addr is not None and sec_base <= requested_addr < sec_base + len(sec_bytes):
        start_rel = requested_addr - sec_base
    elif requested_offset is not None and 0 <= requested_offset < len(sec_bytes):
        start_rel = requested_offset
    elif sec_base <= entry < sec_base + len(sec_bytes):
        start_rel = entry - sec_base
    else:
        start_rel = 0

    code = sec_bytes[start_rel : start_rel + MAX_CODE_WINDOW_BYTES]
    base_addr = sec_base + start_rel

    return {
        "format": "ELF",
        "arch": arch,
        "section_name": sec_name,
        "section_size": len(sec_bytes),
        "entry_point": f"0x{entry:X}" if entry else None,
        "base_addr": base_addr,
        "code": code,
        "symbols": symbols,
        "symbol_map": symbol_map,
        "data_regions": data_regions,
    }


def _extract_pe_code(
    data: bytes,
    requested_offset: int | None = None,
    requested_addr: int | None = None,
) -> dict[str, Any]:
    if not PEFILE_AVAILABLE:
        raise RuntimeError("pefile is required to parse PE executables.")

    pe = pefile.PE(data=data, fast_load=False)
    try:
        machine = pe.FILE_HEADER.Machine
        if machine == 0x8664:
            arch = "x86-64"
        elif machine == 0x014C:
            arch = "x86-32"
        elif machine == 0xAA64:
            arch = "arm64"
        else:
            raise ValueError(f"PE machine type 0x{machine:04X} is outside the current MVP (x86-64, x86-32, ARM64).")

        image_base = int(pe.OPTIONAL_HEADER.ImageBase)
        ep_rva = int(pe.OPTIONAL_HEADER.AddressOfEntryPoint or 0)
        entry_va = image_base + ep_rva if ep_rva else 0

        symbols: list[dict[str, Any]] = []
        symbol_map: dict[int, str] = {}
        if ep_rva:
            symbol_map[entry_va] = "_start (EntryPoint)"
            symbols.append({
                "name": "_start (EntryPoint)",
                "address": f"0x{entry_va:X}",
                "addr_int": entry_va,
                "size": 0,
                "kind": "entry",
            })

        # Add imported IAT entries to symbol map for call annotation
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll_name = entry.dll.decode("utf-8", errors="ignore") if entry.dll else ""
                for imp in entry.imports:
                    if imp.address and imp.name:
                        name = imp.name.decode("utf-8", errors="ignore")
                        symbol_map[int(imp.address)] = f"{dll_name}!{name}" if dll_name else name

        if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
            for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                if exp.address:
                    va = image_base + int(exp.address)
                    name = exp.name.decode("utf-8", errors="ignore") if exp.name else f"ord_{exp.ordinal}"
                    symbol_map[va] = name
                    symbols.append({
                        "name": name,
                        "address": f"0x{va:X}",
                        "addr_int": va,
                        "size": 0,
                        "kind": "export",
                    })
        symbols = symbols[:120]

        IMAGE_SCN_MEM_EXECUTE = 0x20000000
        exec_sections = []
        data_regions: list[dict[str, Any]] = []
        total_data_bytes = 0

        for sec in pe.sections:
            name = sec.Name.decode("utf-8", errors="ignore").strip("\x00")
            if sec.Characteristics & IMAGE_SCN_MEM_EXECUTE:
                exec_sections.append(sec)
            elif name.lower() in {".rdata", ".data", ".rodata"} and total_data_bytes < MAX_TOTAL_DATA_BYTES:
                raw = (sec.get_data() or b"")[:MAX_DATA_REGION_BYTES]
                if raw:
                    data_regions.append({
                        "name": name,
                        "vaddr": image_base + int(sec.VirtualAddress),
                        "bytes": raw,
                    })
                    total_data_bytes += len(raw)

        target_va = requested_addr if requested_addr is not None else entry_va
        chosen = None
        for sec in exec_sections:
            va_start = image_base + int(sec.VirtualAddress)
            va_end = va_start + max(int(sec.Misc_VirtualSize), int(sec.SizeOfRawData))
            if va_start <= target_va < va_end:
                chosen = sec
                break

        if chosen is None:
            for sec in exec_sections:
                name = sec.Name.decode("utf-8", errors="ignore").strip("\x00")
                if name == ".text":
                    chosen = sec
                    break
        if chosen is None and exec_sections:
            chosen = exec_sections[0]
        if chosen is None:
            raise ValueError("No executable section found in this PE file.")

        sec_name = chosen.Name.decode("utf-8", errors="ignore").strip("\x00") or "<exec>"
        sec_bytes = chosen.get_data() or b""
        sec_base = image_base + int(chosen.VirtualAddress)

        if requested_addr is not None and sec_base <= requested_addr < sec_base + len(sec_bytes):
            start_rel = requested_addr - sec_base
        elif requested_offset is not None and 0 <= requested_offset < len(sec_bytes):
            start_rel = requested_offset
        elif sec_base <= entry_va < sec_base + len(sec_bytes):
            start_rel = entry_va - sec_base
        else:
            start_rel = 0

        code = sec_bytes[start_rel : start_rel + MAX_CODE_WINDOW_BYTES]
        base_addr = sec_base + start_rel

        return {
            "format": "PE",
            "arch": arch,
            "section_name": sec_name,
            "section_size": len(sec_bytes),
            "entry_point": f"0x{entry_va:X}" if entry_va else None,
            "base_addr": base_addr,
            "code": code,
            "symbols": symbols,
            "symbol_map": symbol_map,
            "data_regions": data_regions,
        }
    finally:
        pe.close()


def _classify_and_annotate(
    insn,
    arch: str,
    symbol_map: dict[int, str],
    data_regions: list[dict[str, Any]],
) -> tuple[str, int | None, int | None, str | None, bool]:
    mnemonic = (insn.mnemonic or "").lower()
    groups = set(getattr(insn, "groups", []) or [])

    kind = "normal"
    indirect = False
    if mnemonic == "nop" or mnemonic.startswith("nop"):
        kind = "nop"
    elif CS_GRP_RET in groups or mnemonic in {"ret", "retn", "retq", "iret", "iretq"}:
        kind = "ret"
    elif CS_GRP_CALL in groups or mnemonic in {"call", "callq", "bl", "blr"}:
        kind = "call"
    elif CS_GRP_JUMP in groups or (arch == "arm64" and (mnemonic in ARM64_UNCOND_JUMPS or mnemonic.startswith("b."))):
        if (arch == "arm64" and mnemonic in ARM64_UNCOND_JUMPS) or (arch != "arm64" and mnemonic in X86_UNCOND_JUMPS):
            kind = "jump"
        else:
            kind = "cond_jump"
    elif CS_GRP_INT in groups or mnemonic in {"syscall", "int", "int3", "svc"}:
        kind = "interrupt"

    target: int | None = None
    ref_addr: int | None = None
    comment: str | None = None

    try:
        for op in insn.operands:
            if kind in {"jump", "cond_jump", "call"} and op.type == CS_OP_IMM and target is None:
                target = int(op.imm)
            elif (
                arch == "x86-64"
                and X86_REG_RIP is not None
                and op.type == CS_OP_MEM
                and op.mem.base == X86_REG_RIP
            ):
                ref_addr = int(insn.address + insn.size + op.mem.disp)
    except Exception:
        pass

    if kind in {"jump", "cond_jump", "call"} and target is None:
        indirect = True

    # Human-readable annotations strictly grounded in real bytes/symbols
    if target is not None and target in symbol_map:
        comment = symbol_map[target]
    elif ref_addr is not None:
        if ref_addr in symbol_map:
            comment = symbol_map[ref_addr]
        else:
            resolved_str = _read_c_string_from_regions(data_regions, ref_addr)
            comment = resolved_str if resolved_str else f"mem 0x{ref_addr:X}"
    elif indirect and kind == "call":
        comment = "indirect call"
    elif indirect and kind == "jump":
        comment = "indirect jump"
    elif mnemonic in {"syscall", "sysenter"}:
        comment = "OS system call"
    elif mnemonic == "int" and insn.op_str.strip() in {"0x80", "0x2e"}:
        comment = "OS interrupt"
    elif kind == "ret":
        comment = "return"

    return kind, target, ref_addr, comment, indirect


def _build_cfg(instructions: list[dict[str, Any]]) -> dict[str, Any]:
    if not instructions:
        return {"nodes": [], "edges": [], "block_count": 0, "edge_count": 0, "unreachable_count": 0}

    addr_to_idx = {ins["addr_int"]: idx for idx, ins in enumerate(instructions)}
    leaders: set[int] = {0}

    for idx, ins in enumerate(instructions):
        kind = ins["kind"]
        if kind in {"jump", "cond_jump"}:
            t_int = ins.get("target_int")
            if t_int is not None and t_int in addr_to_idx:
                leaders.add(addr_to_idx[t_int])
            if idx + 1 < len(instructions):
                leaders.add(idx + 1)
        elif kind == "ret":
            if idx + 1 < len(instructions):
                leaders.add(idx + 1)

    sorted_leaders = sorted(leaders)
    blocks: list[dict[str, Any]] = []
    start_addr_to_block_id: dict[int, str] = {}

    for b_num, start_idx in enumerate(sorted_leaders):
        end_idx = sorted_leaders[b_num + 1] if b_num + 1 < len(sorted_leaders) else len(instructions)
        block_insns = instructions[start_idx:end_idx]
        if not block_insns:
            continue
        block_id = f"bb_{b_num}"
        start_addr = block_insns[0]["addr_int"]
        last_ins = block_insns[-1]
        start_addr_to_block_id[start_addr] = block_id
        blocks.append({
            "id": block_id,
            "index": b_num,
            "start_addr": block_insns[0]["address"],
            "end_addr": last_ins["address"],
            "start_addr_int": start_addr,
            "term_kind": last_ins["kind"],
            "is_entry": b_num == 0,
            "is_exit": last_ins["kind"] == "ret",
            "indirect_branch": bool(last_ins.get("indirect")),
            "unreachable": False,
            "instructions": block_insns,
            "label": block_insns[0].get("symbol") or block_insns[0]["address"],
        })

    edges: list[dict[str, Any]] = []
    seen_edges: set[tuple[str, str, str]] = set()
    adj: dict[str, list[str]] = {b["id"]: [] for b in blocks}

    edge_labels = {"true": "T", "false": "F", "uncond": "JMP", "fallthrough": ""}

    def add_edge(src: str, dst: str, edge_type: str) -> None:
        key = (src, dst, edge_type)
        if key not in seen_edges:
            seen_edges.add(key)
            edges.append({
                "from": src,
                "to": dst,
                "type": edge_type,
                "label": edge_labels.get(edge_type, ""),
            })
            adj[src].append(dst)

    for b_i, block in enumerate(blocks):
        last = block["instructions"][-1]
        kind = last["kind"]
        t_int = last.get("target_int")
        next_block_id = blocks[b_i + 1]["id"] if b_i + 1 < len(blocks) else None

        if kind == "jump":
            if t_int is not None and t_int in start_addr_to_block_id:
                add_edge(block["id"], start_addr_to_block_id[t_int], "uncond")
        elif kind == "cond_jump":
            if t_int is not None and t_int in start_addr_to_block_id:
                add_edge(block["id"], start_addr_to_block_id[t_int], "true")
            if next_block_id:
                add_edge(block["id"], next_block_id, "false")
        elif kind == "ret":
            continue
        else:
            if next_block_id:
                add_edge(block["id"], next_block_id, "fallthrough")

    # Compute reachability from entry block (bb_0)
    visited: set[str] = set()
    queue = [blocks[0]["id"]]
    visited.add(blocks[0]["id"])
    while queue:
        cur = queue.pop(0)
        for nxt in adj.get(cur, []):
            if nxt not in visited:
                visited.add(nxt)
                queue.append(nxt)

    unreachable_count = 0
    for b in blocks:
        if b["id"] not in visited:
            b["unreachable"] = True
            unreachable_count += 1

    return {
        "nodes": blocks,
        "edges": edges,
        "block_count": len(blocks),
        "edge_count": len(edges),
        "unreachable_count": unreachable_count,
    }


def disassemble_bytes(
    data: bytes,
    *,
    filename: str = "sample",
    mode: str = "auto",
    arch: str = "x86-64",
    base_addr: int = 0x401000,
    offset: int | None = None,
    start_addr: int | None = None,
    max_instructions: int = DEFAULT_MAX_INSTRUCTIONS,
) -> dict[str, Any]:
    if not CAPSTONE_AVAILABLE:
        raise RuntimeError("Capstone is not installed in the backend environment.")
    if not data:
        raise ValueError("Input contains zero bytes.")

    max_insns = max(1, min(int(max_instructions or DEFAULT_MAX_INSTRUCTIONS), HARD_MAX_INSTRUCTIONS))
    req_mode = (mode or "auto").lower().strip()

    if req_mode == "auto":
        if data.startswith(b"\x7fELF"):
            extracted = _extract_elf_code(data, offset, start_addr)
        elif data.startswith(b"MZ"):
            extracted = _extract_pe_code(data, offset, start_addr)
        else:
            extracted = {
                "format": "Raw",
                "arch": arch,
                "section_name": "raw_input",
                "section_size": len(data),
                "entry_point": f"0x{base_addr:X}",
                "base_addr": base_addr,
                "code": data[:MAX_CODE_WINDOW_BYTES],
                "symbols": [],
                "symbol_map": {},
                "data_regions": [],
            }
    elif req_mode == "raw":
        extracted = {
            "format": "Raw",
            "arch": arch,
            "section_name": "raw_input",
            "section_size": len(data),
            "entry_point": f"0x{base_addr:X}",
            "base_addr": base_addr,
            "code": data[:MAX_CODE_WINDOW_BYTES],
            "symbols": [],
            "symbol_map": {},
            "data_regions": [],
        }
    else:
        raise ValueError(f"Unsupported mode '{mode}'. Use 'auto' or 'raw'.")

    md, canon_arch = _make_disassembler(extracted["arch"])
    symbol_map = extracted.get("symbol_map", {})
    data_regions = extracted.get("data_regions", [])

    instructions: list[dict[str, Any]] = []
    truncated = False
    call_targets: set[int] = set()
    annotated_count = 0

    for idx, insn in enumerate(md.disasm(extracted["code"], extracted["base_addr"])):
        if idx >= max_insns:
            truncated = True
            break
        kind, target, ref_addr, comment, indirect = _classify_and_annotate(
            insn, canon_arch, symbol_map, data_regions
        )
        if kind == "call" and target is not None:
            call_targets.add(target)
        if comment:
            annotated_count += 1

        instructions.append({
            "address": f"0x{insn.address:X}",
            "addr_int": int(insn.address),
            "bytes": insn.bytes.hex(" ").upper(),
            "size": int(insn.size),
            "mnemonic": insn.mnemonic,
            "op_str": insn.op_str,
            "kind": kind,
            "indirect": indirect,
            "target": f"0x{target:X}" if target is not None else None,
            "target_int": target,
            "ref_addr": f"0x{ref_addr:X}" if ref_addr is not None else None,
            "comment": comment,
            "symbol": symbol_map.get(int(insn.address)),
        })

    cfg = _build_cfg(instructions)

    return {
        "engine": "capstone",
        "capstone_version": CAPSTONE_VERSION,
        "filename": filename,
        "format": extracted["format"],
        "arch": canon_arch,
        "section_name": extracted["section_name"],
        "section_size": extracted["section_size"],
        "entry_point": extracted["entry_point"],
        "base_addr": f"0x{extracted['base_addr']:X}",
        "instruction_count": len(instructions),
        "annotated_count": annotated_count,
        "truncated": truncated,
        "max_instructions": max_insns,
        "symbols": extracted["symbols"],
        "data_sections": [r["name"] for r in data_regions],
        "call_target_count": len(call_targets),
        "instructions": instructions,
        "cfg": cfg,
    }


def parse_hex_string(hex_str: str) -> bytes:
    cleaned = re.sub(r"0x", "", hex_str or "", flags=re.IGNORECASE)
    cleaned = re.sub(r"[^0-9a-fA-F]", "", cleaned)
    if not cleaned:
        raise ValueError("Please enter valid hexadecimal machine-code bytes (for example: 55 48 89 E5 C3).")
    if len(cleaned) % 2 != 0:
        raise ValueError("Hex byte string has an odd number of digits.")
    return bytes.fromhex(cleaned)
