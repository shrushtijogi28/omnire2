// Real deterministic binary header parsers (ELF, PE/COFF, PCAP/PCAPNG).
// Only extracts fields genuinely present in the uploaded bytes.

export function computeShannonEntropy(bytes) {
  if (!bytes || bytes.length === 0) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < bytes.length; i++) {
    counts[bytes[i]]++;
  }
  let entropy = 0;
  const len = bytes.length;
  for (let i = 0; i < 256; i++) {
    const c = counts[i];
    if (c === 0) continue;
    const p = c / len;
    entropy -= p * Math.log2(p);
  }
  return Math.round(entropy * 1000) / 1000;
}

function readAscii(bytes, offset, maxLen) {
  let out = '';
  const end = Math.min(bytes.length, offset + maxLen);
  for (let i = offset; i < end; i++) {
    const b = bytes[i];
    if (b === 0) break;
    out += b >= 32 && b <= 126 ? String.fromCharCode(b) : '.';
  }
  return out;
}

function hex(val, width = 8) {
  if (typeof val === 'bigint') {
    return '0x' + val.toString(16).toUpperCase().padStart(width, '0');
  }
  return '0x' + (val >>> 0).toString(16).toUpperCase().padStart(width, '0');
}

const ELF_MACHINES = {
  0: 'No specific machine',
  2: 'SPARC',
  3: 'x86 (i386)',
  8: 'MIPS',
  20: 'PowerPC',
  21: 'PowerPC64',
  40: 'ARM (32-bit)',
  42: 'SuperH',
  43: 'SPARC V9',
  50: 'IA-64',
  62: 'x86-64 (AMD64)',
  183: 'AArch64 (ARM64)',
  243: 'RISC-V',
  247: 'eBPF',
};

const ELF_TYPES = {
  0: 'ET_NONE (None)',
  1: 'ET_REL (Relocatable)',
  2: 'ET_EXEC (Executable)',
  3: 'ET_DYN (Shared object / PIE)',
  4: 'ET_CORE (Core file)',
};

const ELF_OSABI = {
  0: 'System V',
  1: 'HP-UX',
  2: 'NetBSD',
  3: 'Linux',
  6: 'Solaris',
  9: 'FreeBSD',
  12: 'OpenBSD',
};

export function parseELF(bytes) {
  if (bytes.length < 52) return null;
  if (bytes[0] !== 0x7f || bytes[1] !== 0x45 || bytes[2] !== 0x4c || bytes[3] !== 0x46) {
    return null;
  }

  const eiClass = bytes[4];
  const is64 = eiClass === 2;
  const is32 = eiClass === 1;
  if (!is64 && !is32) return null;
  if (is64 && bytes.length < 64) return null;

  const eiData = bytes[5];
  const littleEndian = eiData === 1;
  if (eiData !== 1 && eiData !== 2) return null;

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const eType = view.getUint16(16, littleEndian);
  const eMachine = view.getUint16(18, littleEndian);
  const eVersion = view.getUint32(20, littleEndian);

  const entryPoint = is64
    ? hex(view.getBigUint64(24, littleEndian), 16)
    : hex(view.getUint32(24, littleEndian), 8);

  const phOff = is64 ? Number(view.getBigUint64(32, littleEndian)) : view.getUint32(28, littleEndian);
  const shOff = is64 ? Number(view.getBigUint64(40, littleEndian)) : view.getUint32(32, littleEndian);
  const phEntSize = is64 ? view.getUint16(54, littleEndian) : view.getUint16(42, littleEndian);
  const phNum = is64 ? view.getUint16(56, littleEndian) : view.getUint16(44, littleEndian);
  const shEntSize = is64 ? view.getUint16(58, littleEndian) : view.getUint16(46, littleEndian);
  const shNum = is64 ? view.getUint16(60, littleEndian) : view.getUint16(48, littleEndian);
  const shStrNdx = is64 ? view.getUint16(62, littleEndian) : view.getUint16(50, littleEndian);

  const sections = [];
  if (shOff > 0 && shEntSize > 0 && shNum > 0 && shNum <= 512) {
    let strTableOffset = 0;
    let strTableSize = 0;
    if (shStrNdx < shNum) {
      const strEntryPos = shOff + shStrNdx * shEntSize;
      if (strEntryPos + shEntSize <= bytes.length) {
        if (is64 && shEntSize >= 64) {
          strTableOffset = Number(view.getBigUint64(strEntryPos + 24, littleEndian));
          strTableSize = Number(view.getBigUint64(strEntryPos + 32, littleEndian));
        } else if (is32 && shEntSize >= 40) {
          strTableOffset = view.getUint32(strEntryPos + 16, littleEndian);
          strTableSize = view.getUint32(strEntryPos + 20, littleEndian);
        }
      }
    }

    const limit = Math.min(shNum, 64);
    for (let i = 0; i < limit; i++) {
      const pos = shOff + i * shEntSize;
      if (pos + shEntSize > bytes.length) break;

      const nameIdx = view.getUint32(pos, littleEndian);
      const secType = view.getUint32(pos + 4, littleEndian);
      let flags, addr, offset, size;

      if (is64) {
        flags = Number(view.getBigUint64(pos + 8, littleEndian));
        addr = hex(view.getBigUint64(pos + 16, littleEndian), 16);
        offset = Number(view.getBigUint64(pos + 24, littleEndian));
        size = Number(view.getBigUint64(pos + 32, littleEndian));
      } else {
        flags = view.getUint32(pos + 8, littleEndian);
        addr = hex(view.getUint32(pos + 12, littleEndian), 8);
        offset = view.getUint32(pos + 16, littleEndian);
        size = view.getUint32(pos + 20, littleEndian);
      }

      let name = '';
      if (strTableOffset > 0 && strTableOffset + nameIdx < bytes.length && nameIdx < strTableSize) {
        name = readAscii(bytes, strTableOffset + nameIdx, 48);
      }

      const flagLabels = [];
      if (flags & 0x1) flagLabels.push('W');
      if (flags & 0x2) flagLabels.push('A');
      if (flags & 0x4) flagLabels.push('X');

      let entropy = null;
      if (secType !== 8 && size > 0 && offset >= 0 && offset < bytes.length) {
        const end = Math.min(bytes.length, offset + Math.min(size, 1024 * 1024));
        entropy = computeShannonEntropy(bytes.subarray(offset, end));
      }

      sections.push({
        name: name || (i === 0 ? '(NULL)' : `section_${i}`),
        virtualAddress: addr,
        rawOffset: hex(offset, 8),
        size,
        flags: flagLabels.join('') || '—',
        entropy,
        executable: Boolean(flags & 0x4),
        writable: Boolean(flags & 0x1),
      });
    }
  }

  // Inspect ELF program headers client-side for NX / RELRO / Interpreter
  let nxStatus = 'Unknown';
  let relro = false;
  let interp = null;
  if (phOff > 0 && phEntSize > 0 && phNum > 0 && phNum <= 128) {
    for (let i = 0; i < phNum; i++) {
      const pPos = phOff + i * phEntSize;
      if (pPos + phEntSize > bytes.length) break;
      const pType = view.getUint32(pPos, littleEndian);
      if (pType === 0x6474e551) { // PT_GNU_STACK
        const pFlags = is64 ? view.getUint32(pPos + 4, littleEndian) : view.getUint32(pPos + 24, littleEndian);
        nxStatus = (pFlags & 0x1) ? 'Disabled (Exec Stack)' : 'Enabled';
      } else if (pType === 0x6474e552) { // PT_GNU_RELRO
        relro = true;
      } else if (pType === 3) { // PT_INTERP
        const iOff = is64 ? Number(view.getBigUint64(pPos + 8, littleEndian)) : view.getUint32(pPos + 4, littleEndian);
        const iSize = is64 ? Number(view.getBigUint64(pPos + 32, littleEndian)) : view.getUint32(pPos + 16, littleEndian);
        if (iOff > 0 && iSize > 0 && iOff < bytes.length) {
          interp = readAscii(bytes, iOff, Math.min(iSize, 96));
        }
      }
    }
  }

  return {
    kind: 'ELF',
    fields: [
      { label: 'Class', value: is64 ? 'ELF64 (64-bit)' : 'ELF32 (32-bit)' },
      { label: 'Endianness', value: littleEndian ? 'Little-endian' : 'Big-endian' },
      { label: 'OS / ABI', value: ELF_OSABI[bytes[7]] || `Unknown (${bytes[7]})` },
      { label: 'Type', value: ELF_TYPES[eType] || `Unknown (${eType})` },
      { label: 'Architecture', value: ELF_MACHINES[eMachine] || `Machine ID ${eMachine}` },
      { label: 'Version', value: String(eVersion) },
      { label: 'Entry Point', value: entryPoint },
      { label: 'Dynamic Linker', value: interp || 'None / Static' },
      { label: 'Stack NX / RELRO', value: `NX: ${nxStatus} · RELRO: ${relro ? 'Present' : 'Not declared'}` },
      { label: 'Program Headers', value: `${phNum} (offset ${hex(phOff, 6)}, entry ${phEntSize} B)` },
      { label: 'Section Headers', value: `${shNum} (offset ${hex(shOff, 6)}, entry ${shEntSize} B)` },
    ],
    sections,
    totalSections: shNum,
    truncatedSections: shNum > sections.length,
  };
}

const PE_MACHINES = {
  0x014c: 'x86 (i386)',
  0x0200: 'IA-64 (Itanium)',
  0x8664: 'x86-64 (AMD64)',
  0x01c0: 'ARM (32-bit)',
  0x01c4: 'ARMv7 Thumb-2',
  0xaa64: 'ARM64 (AArch64)',
};

const PE_SUBSYSTEMS = {
  0: 'Unknown',
  1: 'Native',
  2: 'Windows GUI',
  3: 'Windows CUI (Console)',
  5: 'OS/2 CUI',
  7: 'POSIX CUI',
  9: 'Windows CE GUI',
  10: 'EFI Application',
  11: 'EFI Boot Service Driver',
  12: 'EFI Runtime Driver',
  14: 'Xbox',
  16: 'Windows Boot Application',
};

export function parsePE(bytes) {
  if (bytes.length < 0x40) return null;
  if (bytes[0] !== 0x4d || bytes[1] !== 0x5a) return null; // 'MZ'

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const peOffset = view.getUint32(0x3c, true);
  if (peOffset <= 0 || peOffset + 24 > bytes.length) return null;

  if (
    bytes[peOffset] !== 0x50 ||
    bytes[peOffset + 1] !== 0x45 ||
    bytes[peOffset + 2] !== 0x00 ||
    bytes[peOffset + 3] !== 0x00
  ) {
    return null;
  }

  const coffPos = peOffset + 4;
  const machine = view.getUint16(coffPos, true);
  const numSections = view.getUint16(coffPos + 2, true);
  const timeDateStamp = view.getUint32(coffPos + 4, true);
  const sizeOfOptional = view.getUint16(coffPos + 16, true);
  const characteristics = view.getUint16(coffPos + 18, true);

  const optPos = coffPos + 20;
  let peFormat = 'Unknown';
  let entryPoint = '—';
  let entryPointVA = '—';
  let imageBase = '—';
  let subsystem = '—';
  const dllProtections = [];

  if (sizeOfOptional >= 24 && optPos + sizeOfOptional <= bytes.length) {
    const magic = view.getUint16(optPos, true);
    if (magic === 0x10b) {
      peFormat = 'PE32 (32-bit)';
      if (sizeOfOptional >= 72) {
        const epRva = view.getUint32(optPos + 16, true);
        const ib = view.getUint32(optPos + 28, true);
        entryPoint = hex(epRva, 8);
        imageBase = hex(ib, 8);
        entryPointVA = epRva > 0 ? hex((ib + epRva) >>> 0, 8) : '—';
        const sub = view.getUint16(optPos + 68, true);
        subsystem = PE_SUBSYSTEMS[sub] || `Subsystem ${sub}`;
        const dllChar = view.getUint16(optPos + 70, true);
        if (dllChar & 0x0040) dllProtections.push('ASLR');
        if (dllChar & 0x0100) dllProtections.push('DEP/NX');
        if (dllChar & 0x0400) dllProtections.push('NoSEH');
        if (dllChar & 0x4000) dllProtections.push('CFG');
        if (dllChar & 0x0020) dllProtections.push('HighEntropyVA');
      }
    } else if (magic === 0x20b) {
      peFormat = 'PE32+ (64-bit)';
      if (sizeOfOptional >= 72) {
        const epRva = view.getUint32(optPos + 16, true);
        const ib = view.getBigUint64(optPos + 24, true);
        entryPoint = hex(epRva, 8);
        imageBase = hex(ib, 16);
        entryPointVA = epRva > 0 ? hex(ib + BigInt(epRva), 16) : '—';
        const sub = view.getUint16(optPos + 68, true);
        subsystem = PE_SUBSYSTEMS[sub] || `Subsystem ${sub}`;
        const dllChar = view.getUint16(optPos + 70, true);
        if (dllChar & 0x0040) dllProtections.push('ASLR');
        if (dllChar & 0x0100) dllProtections.push('DEP/NX');
        if (dllChar & 0x0400) dllProtections.push('NoSEH');
        if (dllChar & 0x4000) dllProtections.push('CFG');
        if (dllChar & 0x0020) dllProtections.push('HighEntropyVA');
      }
    }
  }

  const secStart = optPos + sizeOfOptional;
  const sections = [];
  const limit = Math.min(numSections, 64);

  for (let i = 0; i < limit; i++) {
    const pos = secStart + i * 40;
    if (pos + 40 > bytes.length) break;

    const name = readAscii(bytes, pos, 8) || `sec_${i}`;
    const virtualSize = view.getUint32(pos + 8, true);
    const virtualAddress = view.getUint32(pos + 12, true);
    const rawSize = view.getUint32(pos + 16, true);
    const rawPtr = view.getUint32(pos + 20, true);
    const secChar = view.getUint32(pos + 36, true);

    const flags = [];
    if (secChar & 0x40000000) flags.push('R');
    if (secChar & 0x80000000) flags.push('W');
    if (secChar & 0x20000000) flags.push('X');

    let entropy = null;
    if (rawSize > 0 && rawPtr < bytes.length) {
      const end = Math.min(bytes.length, rawPtr + Math.min(rawSize, 1024 * 1024));
      entropy = computeShannonEntropy(bytes.subarray(rawPtr, end));
    }

    sections.push({
      name,
      virtualAddress: hex(virtualAddress, 8),
      virtualSize,
      rawOffset: hex(rawPtr, 8),
      size: rawSize,
      flags: flags.join('') || '—',
      entropy,
      executable: Boolean(secChar & 0x20000000),
      writable: Boolean(secChar & 0x80000000),
    });
  }

  const compileDate =
    timeDateStamp > 0 ? new Date(timeDateStamp * 1000).toISOString().replace('T', ' ').slice(0, 19) + ' UTC' : 'Not set (0)';

  const isDll = Boolean(characteristics & 0x2000);

  return {
    kind: 'PE',
    fields: [
      { label: 'Format', value: `${peFormat}${isDll ? ' · DLL' : ' · Executable'}` },
      { label: 'Architecture', value: PE_MACHINES[machine] || `Machine ${hex(machine, 4)}` },
      { label: 'Subsystem', value: subsystem },
      { label: 'Entry Point (RVA)', value: entryPoint },
      { label: 'Entry Point (VA)', value: entryPointVA },
      { label: 'Image Base', value: imageBase },
      { label: 'COFF Timestamp', value: compileDate },
      { label: 'Section Count', value: String(numSections) },
      { label: 'Header Flags', value: dllProtections.length > 0 ? dllProtections.join(', ') : 'None declared' },
    ],
    sections,
    totalSections: numSections,
    truncatedSections: numSections > sections.length,
  };
}

const LINK_TYPES = {
  0: 'NULL / Loopback',
  1: 'Ethernet (EN10MB)',
  6: 'IEEE 802.5 Token Ring',
  9: 'PPP',
  101: 'Raw IP',
  105: 'IEEE 802.11 Wireless',
  113: 'Linux Cooked SLL',
  127: 'Radiotap 802.11',
  228: 'Raw IPv4',
  229: 'Raw IPv6',
};

export function parsePCAP(bytes) {
  if (bytes.length < 24) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const magicLE = view.getUint32(0, true);

  // Classic libpcap
  const isLE = magicLE === 0xa1b2c3d4 || magicLE === 0xa1b23c4d;
  const isBE = magicLE === 0xd4c3b2a1 || magicLE === 0x4d3cb2a1;

  if (isLE || isBE) {
    const little = isLE;
    const nano = magicLE === 0xa1b23c4d || magicLE === 0x4d3cb2a1;
    const major = view.getUint16(4, little);
    const minor = view.getUint16(6, little);
    const snapLen = view.getUint32(16, little);
    const network = view.getUint32(20, little);

    let offset = 24;
    let packetCount = 0;
    let totalCaptured = 0;
    let minLen = Infinity;
    let maxLen = 0;
    let firstTs = null;
    let lastTs = null;
    const previewPackets = [];
    const maxWalk = 50000;

    while (offset + 16 <= bytes.length && packetCount < maxWalk) {
      const tsSec = view.getUint32(offset, little);
      const tsFrac = view.getUint32(offset + 4, little);
      const inclLen = view.getUint32(offset + 8, little);
      const origLen = view.getUint32(offset + 12, little);

      if (offset + 16 + inclLen > bytes.length) break;

      const tsMs = tsSec * 1000 + (nano ? Math.floor(tsFrac / 1e6) : Math.floor(tsFrac / 1e3));
      if (firstTs === null || tsMs < firstTs) firstTs = tsMs;
      if (lastTs === null || tsMs > lastTs) lastTs = tsMs;

      totalCaptured += inclLen;
      if (inclLen < minLen) minLen = inclLen;
      if (inclLen > maxLen) maxLen = inclLen;

      if (previewPackets.length < 40) {
        const previewEnd = Math.min(offset + 16 + 16, offset + 16 + inclLen);
        const headBytes = [];
        for (let i = offset + 16; i < previewEnd; i++) {
          headBytes.push(bytes[i].toString(16).toUpperCase().padStart(2, '0'));
        }
        previewPackets.push({
          index: packetCount + 1,
          timestamp: new Date(tsMs).toISOString().replace('T', ' ').slice(0, 23),
          inclLen,
          origLen,
          offset: hex(offset, 8),
          headHex: headBytes.join(' '),
        });
      }

      offset += 16 + inclLen;
      packetCount++;
    }

    return {
      kind: 'PCAP',
      fields: [
        { label: 'Format', value: `libpcap ${major}.${minor} (${nano ? 'ns' : 'µs'} precision)` },
        { label: 'Endianness', value: little ? 'Little-endian' : 'Big-endian' },
        { label: 'Link Layer', value: LINK_TYPES[network] || `DLT ${network}` },
        { label: 'Snap Length', value: `${snapLen} bytes` },
        { label: 'Packets Parsed', value: String(packetCount) },
        { label: 'Captured Payload', value: `${totalCaptured.toLocaleString()} bytes` },
        {
          label: 'Packet Size Range',
          value: packetCount > 0 ? `${minLen} – ${maxLen} bytes` : '—',
        },
        {
          label: 'Time Span',
          value:
            firstTs !== null && lastTs !== null
              ? `${((lastTs - firstTs) / 1000).toFixed(3)} s`
              : '—',
        },
      ],
      packets: previewPackets,
      totalPackets: packetCount,
      truncatedPackets: packetCount > previewPackets.length,
    };
  }

  // PCAPNG
  if (bytes[0] === 0x0a && bytes[1] === 0x0d && bytes[2] === 0x0d && bytes[3] === 0x0a) {
    if (bytes.length < 28) return null;
    const bomLE = view.getUint32(8, true);
    const little = bomLE === 0x1a2b3c4d;
    if (!little && bomLE !== 0x4d3c2b1a) return null;

    let offset = 0;
    let blocks = 0;
    let epbCount = 0;
    let idbCount = 0;
    let shbCount = 0;
    const maxWalk = 50000;

    while (offset + 12 <= bytes.length && blocks < maxWalk) {
      const bType = view.getUint32(offset, little);
      const bLen = view.getUint32(offset + 4, little);
      if (bLen < 12 || offset + bLen > bytes.length) break;
      if (bType === 0x0a0d0d0a) shbCount++;
      else if (bType === 0x00000001) idbCount++;
      else if (bType === 0x00000006) epbCount++;
      offset += bLen;
      blocks++;
    }

    return {
      kind: 'PCAPNG',
      fields: [
        { label: 'Format', value: 'PCAP Next Generation (PCAPNG)' },
        { label: 'Endianness', value: little ? 'Little-endian' : 'Big-endian' },
        { label: 'Total Blocks', value: String(blocks) },
        { label: 'Section Header Blocks', value: String(shbCount) },
        { label: 'Interface Desc Blocks', value: String(idbCount) },
        { label: 'Enhanced Packet Blocks', value: String(epbCount) },
      ],
      packets: [],
      totalPackets: epbCount,
      truncatedPackets: false,
    };
  }

  return null;
}
