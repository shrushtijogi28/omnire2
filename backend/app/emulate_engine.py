"""OmniRE Safe Targeted CPU Emulation Engine (Unicorn).

Executes small x86-64 / x86-32 code snippets or extracted binary code inside
a completely isolated virtual CPU with bounded virtual RAM, read-only data
sections (.rodata/.rdata/.data), and isolated stack. Zero OS access, zero
filesystem, zero network, strict step and time caps.
"""

from __future__ import annotations

import logging
import struct
from typing import Any

from app.disasm_engine import (
    _classify_and_annotate,
    _extract_elf_code,
    _extract_pe_code,
    _make_disassembler,
)

logger = logging.getLogger("omnire.emulate")

try:
    import unicorn  # type: ignore
    from unicorn import (  # type: ignore
        UC_ARCH_X86,
        UC_HOOK_CODE,
        UC_HOOK_INTR,
        UC_HOOK_MEM_INVALID,
        UC_HOOK_MEM_READ,
        UC_HOOK_MEM_WRITE,
        UC_MEM_WRITE,
        UC_MODE_32,
        UC_MODE_64,
        UC_PROT_EXEC,
        UC_PROT_READ,
        UC_PROT_WRITE,
        Uc,
        UcError,
    )
    from unicorn.x86_const import (  # type: ignore
        UC_X86_REG_EAX,
        UC_X86_REG_EBP,
        UC_X86_REG_EBX,
        UC_X86_REG_ECX,
        UC_X86_REG_EDI,
        UC_X86_REG_EDX,
        UC_X86_REG_EFLAGS,
        UC_X86_REG_EIP,
        UC_X86_REG_ESI,
        UC_X86_REG_ESP,
        UC_X86_REG_R8,
        UC_X86_REG_R9,
        UC_X86_REG_RAX,
        UC_X86_REG_RBP,
        UC_X86_REG_RBX,
        UC_X86_REG_RCX,
        UC_X86_REG_RDI,
        UC_X86_REG_RDX,
        UC_X86_REG_RIP,
        UC_X86_REG_RSI,
        UC_X86_REG_RSP,
    )
    UNICORN_AVAILABLE = True
    UNICORN_VERSION = getattr(unicorn, "__version__", "unknown")
except Exception as exc:  # pragma: no cover
    unicorn = None
    UNICORN_AVAILABLE = False
    UNICORN_VERSION = None
    logger.warning("unicorn not available: %s", exc)

PAGE_SIZE = 0x1000
DEFAULT_MAX_STEPS = 100
HARD_MAX_STEPS = 500
MAX_TIMEOUT_US = 2_000_000  # 2 seconds hard wall limit
MAX_CODE_BYTES = 128 * 1024  # 128 KB mapped code limit
MAX_MEM_LOG = 40

STACK_BASE_64 = 0x70000000
STACK_SIZE = 0x10000  # 64 KB
SENTINEL_RET_ADDR = 0x00000000DEAD0000

CPU_FLAG_BITS = [
    ("CF", 0, "Carry"),
    ("PF", 2, "Parity"),
    ("ZF", 6, "Zero"),
    ("SF", 7, "Sign"),
    ("OF", 11, "Overflow"),
]


def emulate_capabilities() -> dict[str, Any]:
    return {
        "active": UNICORN_AVAILABLE,
        "engine": "unicorn" if UNICORN_AVAILABLE else None,
        "unicorn_version": UNICORN_VERSION,
        "supported_arches": ["x86-64", "x86-32"] if UNICORN_AVAILABLE else [],
        "max_steps": HARD_MAX_STEPS,
        "features": ["register_diff", "cpu_flags", "rodata_mapping", "memory_log", "syscall_trap"],
    }


def _page_down(addr: int) -> int:
    return addr & ~(PAGE_SIZE - 1)


def _page_up(size: int) -> int:
    return max(PAGE_SIZE, (size + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1))


def _parse_reg_value(raw: Any) -> int:
    if isinstance(raw, int):
        return raw
    s = str(raw).strip().lower()
    if not s:
        return 0
    return int(s, 16) if s.startswith("0x") else int(s, 10)


def _decode_flags(before_val: int, after_val: int) -> list[dict[str, Any]]:
    out = []
    for name, bit, desc in CPU_FLAG_BITS:
        b = (before_val >> bit) & 1
        a = (after_val >> bit) & 1
        out.append({
            "name": name,
            "desc": desc,
            "before": b,
            "after": a,
            "changed": b != a,
        })
    return out


def _reg_map(canon_arch: str) -> dict[str, int]:
    if canon_arch == "x86-64":
        return {
            "RAX": UC_X86_REG_RAX,
            "RBX": UC_X86_REG_RBX,
            "RCX": UC_X86_REG_RCX,
            "RDX": UC_X86_REG_RDX,
            "RSI": UC_X86_REG_RSI,
            "RDI": UC_X86_REG_RDI,
            "R8": UC_X86_REG_R8,
            "R9": UC_X86_REG_R9,
            "RBP": UC_X86_REG_RBP,
            "RSP": UC_X86_REG_RSP,
            "RIP": UC_X86_REG_RIP,
            "RFLAGS": UC_X86_REG_EFLAGS,
        }
    return {
        "EAX": UC_X86_REG_EAX,
        "EBX": UC_X86_REG_EBX,
        "ECX": UC_X86_REG_ECX,
        "EDX": UC_X86_REG_EDX,
        "ESI": UC_X86_REG_ESI,
        "EDI": UC_X86_REG_EDI,
        "EBP": UC_X86_REG_EBP,
        "ESP": UC_X86_REG_ESP,
        "EIP": UC_X86_REG_EIP,
        "EFLAGS": UC_X86_REG_EFLAGS,
    }


def _map_non_overlapping(uc, mapped_ranges: list[tuple[int, int]], start: int, size: int, perms: int) -> bool:
    p_start = _page_down(start)
    p_end = p_start + _page_up((start - p_start) + size)
    for m_start, m_end in mapped_ranges:
        if not (p_end <= m_start or p_start >= m_end):
            return False
    try:
        uc.mem_map(p_start, p_end - p_start, perms)
        mapped_ranges.append((p_start, p_end))
        return True
    except UcError:
        return False


def emulate_bytes(
    data: bytes,
    *,
    filename: str = "sample",
    mode: str = "auto",
    arch: str = "x86-64",
    base_addr: int = 0x401000,
    start_addr: int | None = None,
    max_steps: int = DEFAULT_MAX_STEPS,
    initial_regs: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if not UNICORN_AVAILABLE:
        raise RuntimeError("Unicorn Engine is not installed in the backend environment.")
    if not data:
        raise ValueError("Input contains zero bytes.")

    steps_limit = max(1, min(int(max_steps or DEFAULT_MAX_STEPS), HARD_MAX_STEPS))
    req_mode = (mode or "auto").lower().strip()

    if req_mode == "auto":
        if data.startswith(b"\x7fELF"):
            extracted = _extract_elf_code(data, requested_addr=start_addr)
        elif data.startswith(b"MZ"):
            extracted = _extract_pe_code(data, requested_addr=start_addr)
        else:
            extracted = {
                "format": "Raw",
                "arch": arch,
                "section_name": "raw_input",
                "base_addr": base_addr,
                "code": data[:MAX_CODE_BYTES],
                "symbol_map": {},
                "data_regions": [],
            }
    elif req_mode == "raw":
        extracted = {
            "format": "Raw",
            "arch": arch,
            "section_name": "raw_input",
            "base_addr": base_addr,
            "code": data[:MAX_CODE_BYTES],
            "symbol_map": {},
            "data_regions": [],
        }
    else:
        raise ValueError(f"Unsupported mode '{mode}'. Use 'auto' or 'raw'.")

    canon_arch = extracted["arch"]
    if canon_arch not in {"x86-64", "x86-32"}:
        raise ValueError(f"Targeted emulation currently supports x86-64 and x86-32 (got '{canon_arch}').")

    code = extracted["code"][:MAX_CODE_BYTES]
    code_base = int(extracted["base_addr"])
    exec_start = int(start_addr) if start_addr is not None else code_base
    if not (code_base <= exec_start < code_base + len(code)):
        raise ValueError(
            f"Start address 0x{exec_start:X} is outside the mapped code window "
            f"(0x{code_base:X}–0x{code_base + len(code):X})."
        )

    uc_mode = UC_MODE_64 if canon_arch == "x86-64" else UC_MODE_32
    word_size = 8 if canon_arch == "x86-64" else 4
    reg_width = 16 if canon_arch == "x86-64" else 8
    mask = (1 << 64) - 1 if canon_arch == "x86-64" else (1 << 32) - 1

    uc = Uc(UC_ARCH_X86, uc_mode)
    md, _ = _make_disassembler(canon_arch)
    symbol_map = extracted.get("symbol_map", {})
    data_regions = extracted.get("data_regions", [])

    mapped_ranges: list[tuple[int, int]] = []

    # Map code region strictly read+execute (RX)
    _map_non_overlapping(uc, mapped_ranges, code_base, len(code) + 16, UC_PROT_READ | UC_PROT_EXEC)
    uc.mem_write(code_base, code)

    # Map isolated stack (RW)
    stack_base = STACK_BASE_64
    _map_non_overlapping(uc, mapped_ranges, stack_base, STACK_SIZE, UC_PROT_READ | UC_PROT_WRITE)

    # Map sentinel return page (RX) so clean RET halts safely
    sentinel = SENTINEL_RET_ADDR if canon_arch == "x86-64" else 0xDEAD0000
    _map_non_overlapping(uc, mapped_ranges, sentinel, PAGE_SIZE, UC_PROT_READ | UC_PROT_EXEC)

    # Safely map read-only binary data sections (.rodata / .rdata / .data) so constant reads work
    mapped_data_sections: list[str] = []
    for reg in data_regions:
        buf = reg.get("bytes") or b""
        vaddr = int(reg.get("vaddr") or 0)
        if not buf or not vaddr:
            continue
        if _map_non_overlapping(uc, mapped_ranges, vaddr, len(buf), UC_PROT_READ):
            try:
                uc.mem_write(vaddr, buf)
                mapped_data_sections.append(reg["name"])
            except UcError:
                pass

    # Push sentinel return address onto stack
    sp = stack_base + STACK_SIZE - 0x200
    sp -= word_size
    pack_fmt = "<Q" if canon_arch == "x86-64" else "<I"
    uc.mem_write(sp, struct.pack(pack_fmt, sentinel))

    regs = _reg_map(canon_arch)
    sp_reg = regs["RSP" if canon_arch == "x86-64" else "ESP"]
    bp_reg = regs["RBP" if canon_arch == "x86-64" else "EBP"]
    ip_reg = regs["RIP" if canon_arch == "x86-64" else "EIP"]
    fl_reg = regs["RFLAGS" if canon_arch == "x86-64" else "EFLAGS"]

    uc.reg_write(sp_reg, sp)
    uc.reg_write(bp_reg, sp)
    uc.reg_write(ip_reg, exec_start)

    if initial_regs:
        for k, v in initial_regs.items():
            name = str(k).upper().strip()
            if name in regs and name not in {"RIP", "EIP", "RSP", "ESP", "RFLAGS", "EFLAGS"}:
                if v is not None and str(v).strip() != "":
                    uc.reg_write(regs[name], _parse_reg_value(v) & mask)

    before_regs = {name: uc.reg_read(rid) for name, rid in regs.items()}
    before_flags = uc.reg_read(fl_reg)

    trace: list[dict[str, Any]] = []
    mem_log: list[dict[str, Any]] = []
    state: dict[str, Any] = {
        "steps": 0,
        "stop_reason": "Completed code window",
        "halted_cleanly": True,
    }

    def hook_code(mu, address, size, _user_data):
        if address == sentinel:
            state["stop_reason"] = "Returned cleanly (hit RET sentinel)"
            state["halted_cleanly"] = True
            mu.emu_stop()
            return

        if state["steps"] >= steps_limit:
            state["stop_reason"] = f"Reached instruction step limit ({steps_limit})"
            state["halted_cleanly"] = True
            mu.emu_stop()
            return

        raw_bytes = bytes(mu.mem_read(address, min(size, 16))) if size > 0 else b""
        mnemonic = "???"
        op_str = ""
        comment = None
        try:
            decoded = next(md.disasm(raw_bytes, address), None)
            if decoded:
                mnemonic = decoded.mnemonic
                op_str = decoded.op_str
                _, _, _, comment, _ = _classify_and_annotate(decoded, canon_arch, symbol_map, data_regions)
        except Exception:
            pass

        if raw_bytes.startswith(b"\x0f\x05") or raw_bytes.startswith(b"\x0f\x34"):
            state["steps"] += 1
            trace.append({
                "step": state["steps"],
                "address": f"0x{address:X}",
                "bytes": raw_bytes.hex(" ").upper(),
                "mnemonic": mnemonic,
                "op_str": op_str,
                "comment": "OS syscall blocked (isolated mode)",
                "trapped": True,
            })
            state["stop_reason"] = f"OS syscall trapped safely at 0x{address:X} (isolated mode)"
            state["halted_cleanly"] = True
            mu.emu_stop()
            return

        state["steps"] += 1
        trace.append({
            "step": state["steps"],
            "address": f"0x{address:X}",
            "bytes": raw_bytes.hex(" ").upper(),
            "mnemonic": mnemonic,
            "op_str": op_str,
            "comment": comment,
            "trapped": False,
        })

    def hook_mem_rw(_mu, access, address, size, value, _user_data):
        if len(mem_log) >= MAX_MEM_LOG:
            return
        op = "WRITE" if access == UC_MEM_WRITE else "READ"
        region = "stack" if stack_base <= address < stack_base + STACK_SIZE else "memory"
        mem_log.append({
            "step": state["steps"],
            "op": op,
            "region": region,
            "address": f"0x{address:X}",
            "size": int(size),
            "value": f"0x{int(value) & ((1 << (min(size, 8) * 8)) - 1):X}" if op == "WRITE" else None,
        })

    def hook_intr(mu, intno, _user_data):
        cur_ip = mu.reg_read(ip_reg)
        state["stop_reason"] = f"Interrupt/syscall (int 0x{intno:02X}) trapped safely at 0x{cur_ip:X}"
        state["halted_cleanly"] = True
        mu.emu_stop()

    def hook_mem_invalid(mu, _access, address, size, _value, _user_data):
        state["stop_reason"] = f"Stopped on unmapped memory access at 0x{address:X} (size {size} B)"
        state["halted_cleanly"] = False
        mu.emu_stop()
        return False

    uc.hook_add(UC_HOOK_CODE, hook_code)
    uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, hook_mem_rw)
    uc.hook_add(UC_HOOK_INTR, hook_intr)
    uc.hook_add(UC_HOOK_MEM_INVALID, hook_mem_invalid)

    code_end = code_base + len(code)
    try:
        uc.emu_start(exec_start, code_end, timeout=MAX_TIMEOUT_US, count=steps_limit + 2)
    except UcError as exc:
        if state["stop_reason"] == "Completed code window":
            state["stop_reason"] = f"Emulation halted: {exc}"
            state["halted_cleanly"] = False

    after_regs = {name: uc.reg_read(rid) for name, rid in regs.items()}
    after_flags = uc.reg_read(fl_reg)

    register_diff = [
        {
            "name": name,
            "before": f"0x{before_regs[name]:0{reg_width}X}",
            "after": f"0x{after_regs[name]:0{reg_width}X}",
            "decimal": str(after_regs[name]),
            "changed": before_regs[name] != after_regs[name],
        }
        for name in regs
    ]

    return {
        "engine": "unicorn",
        "unicorn_version": UNICORN_VERSION,
        "filename": filename,
        "format": extracted["format"],
        "arch": canon_arch,
        "base_addr": f"0x{code_base:X}",
        "start_addr": f"0x{exec_start:X}",
        "mapped_data_sections": mapped_data_sections,
        "steps_executed": state["steps"],
        "max_steps": steps_limit,
        "stop_reason": state["stop_reason"],
        "halted_cleanly": state["halted_cleanly"],
        "registers": register_diff,
        "flags": _decode_flags(before_flags, after_flags),
        "memory_log": mem_log,
        "trace": trace,
    }
