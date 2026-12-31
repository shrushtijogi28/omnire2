// Genuine client-side static file analysis engine.
// Every metric, hash, byte sequence, header field, and string is computed
// directly from the uploaded file's real bytes. Zero synthetic or mock data.

import { computeShannonEntropy, parseELF, parsePE, parsePCAP } from './headerParser';
import { getEngineStatus } from './apiConfig';

// Non-persisted in-memory store for raw bytes so Hex Inspector can page through real file data.
const rawByteCache = new Map();
const MAX_CACHE_BYTES = 64 * 1024 * 1024; // 64 MB per file cached for hex paging

export function getCachedBytes(id) {
  return rawByteCache.get(id) || null;
}

export function clearCachedBytes(id) {
  if (id) rawByteCache.delete(id);
  else rawByteCache.clear();
}

export function formatBytes(bytes) {
  if (bytes === 0) return '0 B';
  if (!Number.isFinite(bytes) || bytes < 0) return '—';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const exp = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const val = bytes / Math.pow(1024, exp);
  return `${exp === 0 ? val : val.toFixed(val >= 100 ? 0 : val >= 10 ? 1 : 2)} ${units[exp]}`;
}

export function formatOffset(num, width = 8) {
  return '0x' + (num >>> 0).toString(16).toUpperCase().padStart(width, '0');
}

// IEEE 802.3 CRC-32 table
const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let j = 0; j < 8; j++) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

export function computeCRC32(bytes) {
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    crc = CRC32_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  }
  return ((crc ^ 0xffffffff) >>> 0).toString(16).toUpperCase().padStart(8, '0');
}

function bufferToHex(buf) {
  const arr = new Uint8Array(buf);
  let out = '';
  for (let i = 0; i < arr.length; i++) {
    out += arr[i].toString(16).padStart(2, '0');
  }
  return out;
}

async function computeDigest(algorithm, buffer) {
  if (typeof crypto !== 'undefined' && crypto.subtle && crypto.subtle.digest) {
    const hash = await crypto.subtle.digest(algorithm, buffer);
    return bufferToHex(hash);
  }
  return 'Unavailable (Web Crypto API required)';
}

function matchPrefix(bytes, signature, offset = 0) {
  if (bytes.length < offset + signature.length) return false;
  for (let i = 0; i < signature.length; i++) {
    if (signature[i] !== null && bytes[offset + i] !== signature[i]) return false;
  }
  return true;
}

const MAGIC_SIGNATURES = [
  { sig: [0x7f, 0x45, 0x4c, 0x46], label: 'ELF Binary', category: 'Executable', executable: true },
  { sig: [0x4d, 0x5a], label: 'PE / MZ Executable (Windows)', category: 'Executable', executable: true },
  { sig: [0xfe, 0xed, 0xfa, 0xce], label: 'Mach-O 32-bit (BE)', category: 'Executable', executable: true },
  { sig: [0xce, 0xfa, 0xed, 0xfe], label: 'Mach-O 32-bit (LE)', category: 'Executable', executable: true },
  { sig: [0xfe, 0xed, 0xfa, 0xcf], label: 'Mach-O 64-bit (BE)', category: 'Executable', executable: true },
  { sig: [0xcf, 0xfa, 0xed, 0xfe], label: 'Mach-O 64-bit (LE)', category: 'Executable', executable: true },
  { sig: [0xca, 0xfe, 0xba, 0xbe], label: 'Mach-O Fat / Java Class', category: 'Executable', executable: true },
  { sig: [0x00, 0x61, 0x73, 0x6d], label: 'WebAssembly Module (.wasm)', category: 'Executable', executable: true },
  { sig: [0x64, 0x65, 0x78, 0x0a], label: 'Android DEX Bytecode', category: 'Executable', executable: true },
  { sig: [0xd4, 0xc3, 0xb2, 0xa1], label: 'libpcap Capture (LE, µs)', category: 'Network Capture', executable: false },
  { sig: [0xa1, 0xb2, 0xc3, 0xd4], label: 'libpcap Capture (BE, µs)', category: 'Network Capture', executable: false },
  { sig: [0x4d, 0x3c, 0xb2, 0xa1], label: 'libpcap Capture (LE, ns)', category: 'Network Capture', executable: false },
  { sig: [0xa1, 0xb2, 0x3c, 0x4d], label: 'libpcap Capture (BE, ns)', category: 'Network Capture', executable: false },
  { sig: [0x0a, 0x0d, 0x0d, 0x0a], label: 'PCAPNG Capture', category: 'Network Capture', executable: false },
  { sig: [0x50, 0x4b, 0x03, 0x04], label: 'ZIP Archive (JAR/APK/DOCX/XLSX)', category: 'Archive', executable: false },
  { sig: [0x50, 0x4b, 0x05, 0x06], label: 'ZIP Archive (Empty)', category: 'Archive', executable: false },
  { sig: [0x1f, 0x8b, 0x08], label: 'GZIP Compressed Stream', category: 'Archive', executable: false },
  { sig: [0x42, 0x5a, 0x68], label: 'BZIP2 Compressed Archive', category: 'Archive', executable: false },
  { sig: [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00], label: 'XZ Compressed Archive', category: 'Archive', executable: false },
  { sig: [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c], label: '7-Zip Archive', category: 'Archive', executable: false },
  { sig: [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07], label: 'RAR Archive', category: 'Archive', executable: false },
  { sig: [0x75, 0x73, 0x74, 0x61, 0x72], offset: 257, label: 'TAR Archive (USTAR)', category: 'Archive', executable: false },
  { sig: [0x25, 0x50, 0x44, 0x46], label: 'PDF Document', category: 'Document', executable: false },
  { sig: [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1], label: 'OLE2 Compound Document (MSI/DOC/XLS)', category: 'Document', executable: false },
  { sig: [0x7b, 0x5c, 0x72, 0x74, 0x66], label: 'RTF Document', category: 'Document', executable: false },
  { sig: [0x53, 0x51, 0x4c, 0x69, 0x74, 0x65, 0x20, 0x66], label: 'SQLite 3 Database', category: 'Database', executable: false },
  { sig: [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], label: 'PNG Image', category: 'Media', executable: false },
  { sig: [0xff, 0xd8, 0xff], label: 'JPEG Image', category: 'Media', executable: false },
  { sig: [0x47, 0x49, 0x46, 0x38], label: 'GIF Image', category: 'Media', executable: false },
  { sig: [0x52, 0x49, 0x46, 0x46], label: 'RIFF Container (WAV/AVI/WebP)', category: 'Media', executable: false },
  { sig: [0x49, 0x44, 0x33], label: 'MP3 Audio (ID3)', category: 'Media', executable: false },
  { sig: [0x66, 0x4c, 0x61, 0x43], label: 'FLAC Audio', category: 'Media', executable: false },
  { sig: [0x4f, 0x67, 0x67, 0x53], label: 'OGG Container', category: 'Media', executable: false },
  { sig: [0x42, 0x4d], label: 'BMP Image', category: 'Media', executable: false },
  { sig: [0x23, 0x21], label: 'Executable Script (Shebang #!)', category: 'Script', executable: true },
];

export function detectMagicFormat(bytes, fileName = '') {
  const headSlice = bytes.subarray(0, Math.min(16, bytes.length));
  const magicHex = Array.from(headSlice)
    .map((b) => b.toString(16).toUpperCase().padStart(2, '0'))
    .join(' ');

  if (bytes.length === 0) {
    return {
      label: 'Empty File (0 bytes)',
      category: 'Empty',
      executable: false,
      magicHex: '',
      detectionMethod: 'Length check',
    };
  }

  for (const entry of MAGIC_SIGNATURES) {
    if (matchPrefix(bytes, entry.sig, entry.offset || 0)) {
      let label = entry.label;
      // Refine ZIP container label gently by extension only when magic already confirms ZIP
      const lower = fileName.toLowerCase();
      if (entry.label.startsWith('ZIP Archive') && lower) {
        if (lower.endsWith('.apk')) label = 'Android Package (APK / ZIP)';
        else if (lower.endsWith('.jar')) label = 'Java Archive (JAR / ZIP)';
        else if (lower.endsWith('.docx')) label = 'Word Document (DOCX / ZIP)';
        else if (lower.endsWith('.xlsx')) label = 'Excel Workbook (XLSX / ZIP)';
        else if (lower.endsWith('.pptx')) label = 'PowerPoint Deck (PPTX / ZIP)';
      }
      return {
        label,
        category: entry.category,
        executable: entry.executable,
        magicHex,
        detectionMethod: 'Magic byte signature',
      };
    }
  }

  // Check if file starts predominantly with valid printable text
  const probeLen = Math.min(bytes.length, 4096);
  let printableCount = 0;
  let nullCount = 0;
  for (let i = 0; i < probeLen; i++) {
    const b = bytes[i];
    if (b === 0) nullCount++;
    if ((b >= 32 && b <= 126) || b === 9 || b === 10 || b === 13 || b >= 0x80) printableCount++;
  }

  if (nullCount === 0 && printableCount / probeLen > 0.94) {
    const preview = new TextDecoder('utf-8', { fatal: false }).decode(bytes.subarray(0, Math.min(256, bytes.length))).trimStart();
    if (preview.startsWith('{') || preview.startsWith('[')) {
      return { label: 'JSON / Structured Text', category: 'Text', executable: false, magicHex, detectionMethod: 'Text structure heuristic' };
    }
    if (/^<\?xml/i.test(preview)) {
      return { label: 'XML Document', category: 'Text', executable: false, magicHex, detectionMethod: 'Text structure heuristic' };
    }
    if (/^<!doctype html|^<html/i.test(preview)) {
      return { label: 'HTML Document', category: 'Text', executable: false, magicHex, detectionMethod: 'Text structure heuristic' };
    }
    const lower = fileName.toLowerCase();
    if (lower.endsWith('.ps1') || lower.endsWith('.bat') || lower.endsWith('.cmd') || lower.endsWith('.sh') || lower.endsWith('.py') || lower.endsWith('.js')) {
      return { label: 'Source / Script Text', category: 'Script', executable: true, magicHex, detectionMethod: 'UTF-8 content + extension' };
    }
    return { label: 'Plain Text / UTF-8', category: 'Text', executable: false, magicHex, detectionMethod: 'Byte range heuristic' };
  }

  return {
    label: 'Unrecognized Binary Data',
    category: 'Binary',
    executable: false,
    magicHex,
    detectionMethod: 'No matching magic signature',
  };
}

export function buildEntropyProfile(bytes, targetBins = 72) {
  if (bytes.length === 0) {
    return { overall: 0, bins: [], highEntropyBinCount: 0, minBin: 0, maxBin: 0 };
  }

  const overall = computeShannonEntropy(bytes);
  const binCount = Math.min(targetBins, Math.max(1, Math.ceil(bytes.length / 64)));
  const binSize = Math.ceil(bytes.length / binCount);
  const bins = [];
  let highEntropyBinCount = 0;
  let minBin = 8;
  let maxBin = 0;

  for (let i = 0; i < binCount; i++) {
    const start = i * binSize;
    if (start >= bytes.length) break;
    const end = Math.min(bytes.length, start + binSize);
    const slice = bytes.subarray(start, end);
    const value = computeShannonEntropy(slice);
    if (value >= 7.0) highEntropyBinCount++;
    if (value < minBin) minBin = value;
    if (value > maxBin) maxBin = value;
    bins.push({
      index: i,
      startOffset: start,
      endOffset: end - 1,
      size: end - start,
      entropy: value,
    });
  }

  return {
    overall,
    bins,
    highEntropyBinCount,
    minBin: bins.length ? minBin : 0,
    maxBin: bins.length ? maxBin : 0,
  };
}

// Objective notable API / shell / execution tokens searched inside extracted strings.
// Strictly labeled as string observations — never presented as a malware verdict.
const NOTABLE_TOKENS = [
  'VirtualAlloc',
  'VirtualProtect',
  'CreateRemoteThread',
  'WriteProcessMemory',
  'ReadProcessMemory',
  'OpenProcess',
  'LoadLibrary',
  'GetProcAddress',
  'ShellExecute',
  'WinExec',
  'CreateProcess',
  'RegSetValue',
  'RegCreateKey',
  'InternetOpen',
  'URLDownloadToFile',
  'WSAStartup',
  'IsDebuggerPresent',
  'NtUnmapViewOfSection',
  'powershell',
  'cmd.exe',
  '/bin/sh',
  '/bin/bash',
  'chmod +x',
  'curl ',
  'wget ',
  'mprotect',
  'ptrace',
  'dlopen',
  'dlsym',
  'execve',
  'socket',
  'eval(',
  'atob(',
  'base64',
];

const NOTABLE_REGEX = new RegExp(
  NOTABLE_TOKENS.map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|'),
  'i'
);
const URL_REGEX = /https?:\/\/[^\s"'<>\\`]{4,}/i;
const IPV4_REGEX = /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/;
const EMAIL_REGEX = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/;
const PATH_REGEX = /(?:[A-Za-z]:\\[\\\w.\- ]{3,}|\/(?:etc|usr|var|tmp|bin|proc|sys|dev|home|lib)\/[\w./-]+)/;

export function extractStrings(bytes, minLength = 5, maxStrings = 600, maxScanBytes = 8 * 1024 * 1024) {
  const limit = Math.min(bytes.length, maxScanBytes);
  const strings = [];
  const counts = { total: 0, urls: 0, ips: 0, emails: 0, paths: 0, keywords: 0 };
  const matchedKeywords = new Set();

  let start = -1;
  let current = '';

  const flush = (offset) => {
    if (current.length >= minLength) {
      let kind = 'ascii';
      if (URL_REGEX.test(current)) {
        kind = 'url';
        counts.urls++;
      } else if (NOTABLE_REGEX.test(current)) {
        kind = 'keyword';
        counts.keywords++;
        const m = current.match(NOTABLE_REGEX);
        if (m) matchedKeywords.add(m[0]);
      } else if (EMAIL_REGEX.test(current)) {
        kind = 'email';
        counts.emails++;
      } else if (IPV4_REGEX.test(current)) {
        kind = 'ip';
        counts.ips++;
      } else if (PATH_REGEX.test(current)) {
        kind = 'path';
        counts.paths++;
      }

      counts.total++;
      if (strings.length < maxStrings) {
        strings.push({
          offset,
          kind,
          value: current.length > 260 ? current.slice(0, 260) + '…' : current,
        });
      }
    }
    current = '';
    start = -1;
  };

  for (let i = 0; i < limit; i++) {
    const b = bytes[i];
    if (b >= 32 && b <= 126) {
      if (start === -1) start = i;
      current += String.fromCharCode(b);
      if (current.length >= 512) flush(start);
    } else if (start !== -1) {
      flush(start);
    }
  }
  if (start !== -1) flush(start);

  return {
    strings,
    stats: {
      ...counts,
      capped: counts.total > maxStrings,
      partialScan: bytes.length > maxScanBytes,
      scannedBytes: limit,
      matchedKeywords: Array.from(matchedKeywords),
    },
  };
}

function buildObservations({ file, format, entropy, headerInfo, stringStats }) {
  const obs = [];

  if (file.size === 0) {
    obs.push({
      level: 'info',
      title: 'Zero-byte file uploaded',
      detail: 'The file contains no bytes to hash meaningfully or inspect for headers, entropy, or strings.',
    });
    return obs;
  }

  if (format.executable) {
    obs.push({
      level: 'amber',
      title: `Executable / script format detected: ${format.label}`,
      detail: 'File signature or extension corresponds to code that can execute on a host OS or runtime. Static inspection only — never run untrusted samples live.',
    });
  } else {
    obs.push({
      level: 'info',
      title: `File signature identified as ${format.label}`,
      detail: `Classification determined via ${format.detectionMethod.toLowerCase()}.`,
    });
  }

  if (entropy.overall >= 7.5) {
    obs.push({
      level: 'amber',
      title: `Very high overall entropy (${entropy.overall.toFixed(2)} bits/byte)`,
      detail: 'Byte distribution is near-uniform. Common in encrypted data, compressed archives, media containers, or packed binaries.',
    });
  } else if (entropy.overall >= 7.0) {
    obs.push({
      level: 'amber',
      title: `Elevated overall entropy (${entropy.overall.toFixed(2)} bits/byte)`,
      detail: `${entropy.highEntropyBinCount} of ${entropy.bins.length} inspected offset regions exceed 7.0 bits/byte.`,
    });
  } else {
    obs.push({
      level: 'neutral',
      title: `Moderate / structured byte entropy (${entropy.overall.toFixed(2)} bits/byte)`,
      detail: 'Consistent with typical unencrypted code, text, documents, or uncompressed data.',
    });
  }

  if (headerInfo && Array.isArray(headerInfo.sections)) {
    const rwx = headerInfo.sections.filter((s) => s.executable && s.writable);
    if (rwx.length > 0) {
      obs.push({
        level: 'amber',
        title: `${rwx.length} section(s) marked both writable and executable`,
        detail: `Observed section(s): ${rwx.map((s) => s.name).join(', ')}. Writable+executable memory is worth manual review.`,
      });
    }
    const highEntSecs = headerInfo.sections.filter((s) => s.entropy !== null && s.entropy >= 7.2);
    if (highEntSecs.length > 0) {
      obs.push({
        level: 'amber',
        title: `${highEntSecs.length} binary section(s) with entropy >= 7.2`,
        detail: `Observed section(s): ${highEntSecs.map((s) => `${s.name} (${s.entropy.toFixed(2)})`).join(', ')}.`,
      });
    }
  }

  if (stringStats.urls > 0) {
    obs.push({
      level: 'info',
      title: `${stringStats.urls} HTTP/HTTPS URL string(s) extracted`,
      detail: 'Inspect the Strings & Patterns tab to review the exact URLs and offsets found in the file.',
    });
  }

  if (stringStats.ips > 0) {
    obs.push({
      level: 'info',
      title: `${stringStats.ips} IPv4-shaped string(s) extracted`,
      detail: 'May represent network endpoints, version numbers, or OIDs — verify in context in the Strings tab.',
    });
  }

  if (stringStats.keywords > 0) {
    const preview = stringStats.matchedKeywords.slice(0, 8).join(', ');
    obs.push({
      level: 'amber',
      title: `${stringStats.keywords} notable API / command string hit(s)`,
      detail: `Matched token(s): ${preview}${stringStats.matchedKeywords.length > 8 ? '…' : ''}. Presence of API names alone is not proof of malicious intent.`,
    });
  }

  return obs;
}

const nextFrame = () => new Promise((resolve) => requestAnimationFrame(resolve));

export async function analyzeFile(file, onProgress) {
  const report = (stage, percent) => {
    if (onProgress) onProgress({ stage, percent });
  };

  report('Reading file bytes…', 10);
  await nextFrame();
  const buffer = await file.arrayBuffer();
  const bytes = new Uint8Array(buffer);

  report('Computing SHA-256, SHA-1, and CRC-32 hashes…', 28);
  await nextFrame();
  const [sha256, sha1] = await Promise.all([
    computeDigest('SHA-256', buffer),
    computeDigest('SHA-1', buffer),
  ]);
  const crc32 = computeCRC32(bytes);

  report('Detecting magic bytes & file format…', 46);
  await nextFrame();
  const format = detectMagicFormat(bytes, file.name);

  report('Parsing structured binary headers (if applicable)…', 62);
  await nextFrame();
  const headerInfo = parseELF(bytes) || parsePE(bytes) || parsePCAP(bytes) || null;

  report('Calculating overall & regional Shannon entropy…', 76);
  await nextFrame();
  const entropy = buildEntropyProfile(bytes, 72);

  report('Extracting printable strings & pattern indicators…', 90);
  await nextFrame();
  const { strings, stats: stringStats } = extractStrings(bytes);

  const id = `${sha256.slice(0, 16)}-${file.size}-${Date.now()}`;
  const hasCachedBytes = bytes.length <= MAX_CACHE_BYTES;
  if (hasCachedBytes) {
    rawByteCache.set(id, bytes);
  }

  const fileMeta = {
    name: file.name,
    size: file.size,
    mime: file.type || '',
    lastModified: file.lastModified || null,
    extension: file.name.includes('.') ? file.name.split('.').pop().toLowerCase() : '',
  };

  const observations = buildObservations({
    file: fileMeta,
    format,
    entropy,
    headerInfo,
    stringStats,
  });

  // Compact preview header bytes (first 256 B) persisted so Hex tab always has at least head bytes after reload
  const headPreview = Array.from(bytes.subarray(0, Math.min(256, bytes.length)));

  report('First-pass static triage complete', 100);

  return {
    id,
    analyzedAt: Date.now(),
    backendStatus: getEngineStatus(),
    file: fileMeta,
    format,
    hashes: { sha256, sha1, crc32 },
    entropy,
    headerInfo,
    strings,
    stringStats,
    observations,
    headPreview,
    hasFullBytesInMemory: hasCachedBytes,
  };
}
