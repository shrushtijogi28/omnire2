// Backend integration contract & live client for OmniRE.
// Set VITE_API_BASE_URL in .env for a separate backend origin (e.g. http://localhost:8000),
// or VITE_SAME_ORIGIN_API=true when FastAPI serves the built frontend from the same URL.

export const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL || '').trim().replace(/\/+$/, '');
export const SAME_ORIGIN_API = String(import.meta.env.VITE_SAME_ORIGIN_API || '').toLowerCase() === 'true';

export const isBackendConfigured = () => API_BASE_URL.length > 0 || SAME_ORIGIN_API;

export const BACKEND_ENGINES = [
  {
    id: 'yara',
    name: 'YARA Rule Scanner',
    category: 'Detection',
    endpoint: '/api/v1/scan/yara',
    description: 'Local pattern-based YARA rule matching for packers, droppers, webshells, and signatures.',
  },
  {
    id: 'heuristics',
    name: 'PE / ELF & File Heuristics',
    category: 'Static',
    endpoint: '/api/v1/scan/signatures',
    description: 'Offline deep header, import capability, RWX section, mismatch, and script heuristics.',
  },
  {
    id: 'av_signatures',
    name: 'AV Signature & Hash Reputation',
    category: 'Detection',
    endpoint: '/api/v1/scan/signatures',
    description: 'Optional ClamAV / VirusTotal / MalwareBazaar lookup (not enabled in Option A).',
  },
  {
    id: 'sandbox',
    name: 'Dynamic Sandbox & Emulator',
    category: 'Behavioral',
    endpoint: '/api/v1/emulate',
    description: 'Isolated execution & targeted emulation to observe runtime behavior.',
  },
  {
    id: 'disasm',
    name: 'Disassembler & CFG',
    category: 'Static',
    endpoint: '/api/v1/disasm',
    description: 'Instruction disassembly and control-flow graph generation (MVP: x86-64).',
  },
  {
    id: 'protocol',
    name: 'Protocol Field Inference',
    category: 'Network',
    endpoint: '/api/v1/protocol/infer',
    description: 'Automated field boundary and message structure inference from captures.',
  },
  {
    id: 'ai_triage',
    name: 'AI-Assisted Triage',
    category: 'Synthesis',
    endpoint: '/api/v1/ai/summarize',
    description: 'Human-approved analyst suggestions and function/indicator summaries.',
  },
];

export function getEngineStatus(health = null) {
  if (health?.online) {
    const ruleCount = health.engines?.yara?.rule_file_count ?? 0;
    return {
      connected: true,
      label: `API Connected · ${ruleCount} YARA rule file(s)`,
      state: 'connected',
    };
  }
  if (!isBackendConfigured()) {
    return {
      connected: false,
      label: 'Frontend only · Backend not configured',
      state: 'not_configured',
    };
  }
  return {
    connected: false,
    label: `Configured (${API_BASE_URL || 'same-origin'}) · Offline`,
    state: 'configured_offline',
  };
}

export async function checkBackendHealth(timeoutMs = 3500) {
  if (!isBackendConfigured()) {
    return { online: false, reason: 'not_configured' };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(`${API_BASE_URL}/api/v1/health`, {
      method: 'GET',
      signal: controller.signal,
    });
    if (!res.ok) {
      return { online: false, reason: `HTTP ${res.status}` };
    }
    const data = await res.json();
    return { online: true, ...data };
  } catch (err) {
    return {
      online: false,
      reason: err instanceof Error ? err.message : 'Unreachable',
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function runBackendMalwareAnalysis(file, timeoutMs = 45000) {
  if (!isBackendConfigured()) {
    throw new Error('Backend API URL is not configured.');
  }

  const formData = new FormData();
  formData.append('file', file, file.name);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(`${API_BASE_URL}/api/v1/scan/analyze`, {
      method: 'POST',
      body: formData,
      signal: controller.signal,
    });
    if (!res.ok) {
      let detail = `Backend returned HTTP ${res.status}`;
      try {
        const body = await res.json();
        if (body?.detail) detail = body.detail;
      } catch {
        // ignore JSON parse failure
      }
      throw new Error(detail);
    }
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

export async function runBackendDisasm(file, opts = {}, timeoutMs = 45000) {
  if (!isBackendConfigured()) {
    throw new Error('Backend API URL is not configured.');
  }

  const formData = new FormData();
  formData.append('file', file, file.name);
  formData.append('mode', opts.mode || 'auto');
  formData.append('arch', opts.arch || 'x86-64');
  formData.append('base_addr', opts.baseAddr || '0x401000');
  if (opts.offset) formData.append('offset', opts.offset);
  if (opts.startAddr) formData.append('start_addr', opts.startAddr);
  formData.append('max_instructions', String(opts.maxInstructions || 400));

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(`${API_BASE_URL}/api/v1/disasm`, {
      method: 'POST',
      body: formData,
      signal: controller.signal,
    });
    if (!res.ok) {
      let detail = `Backend returned HTTP ${res.status}`;
      try {
        const body = await res.json();
        if (body?.detail) detail = body.detail;
      } catch {
        // ignore JSON parse failure
      }
      throw new Error(detail);
    }
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

export async function runBackendDisasmHex(hex, opts = {}, timeoutMs = 20000) {
  if (!isBackendConfigured()) {
    throw new Error('Backend API URL is not configured.');
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(`${API_BASE_URL}/api/v1/disasm/hex`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        hex,
        arch: opts.arch || 'x86-64',
        base_addr: opts.baseAddr || '0x401000',
        max_instructions: opts.maxInstructions || 400,
      }),
      signal: controller.signal,
    });
    if (!res.ok) {
      let detail = `Backend returned HTTP ${res.status}`;
      try {
        const body = await res.json();
        if (body?.detail) detail = body.detail;
      } catch {
        // ignore JSON parse failure
      }
      throw new Error(detail);
    }
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

export async function runBackendEmulate(file, opts = {}, timeoutMs = 20000) {
  if (!isBackendConfigured()) {
    throw new Error('Backend API URL is not configured.');
  }

  const formData = new FormData();
  formData.append('file', file, file.name);
  formData.append('mode', opts.mode || 'auto');
  formData.append('arch', opts.arch || 'x86-64');
  formData.append('base_addr', opts.baseAddr || '0x401000');
  if (opts.startAddr) formData.append('start_addr', opts.startAddr);
  formData.append('max_steps', String(opts.maxSteps || 100));
  formData.append('registers', JSON.stringify(opts.registers || {}));

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(`${API_BASE_URL}/api/v1/emulate`, {
      method: 'POST',
      body: formData,
      signal: controller.signal,
    });
    if (!res.ok) {
      let detail = `Backend returned HTTP ${res.status}`;
      try {
        const body = await res.json();
        if (body?.detail) detail = body.detail;
      } catch {
        // ignore JSON parse failure
      }
      throw new Error(detail);
    }
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

export async function runBackendEmulateHex(hex, opts = {}, timeoutMs = 20000) {
  if (!isBackendConfigured()) {
    throw new Error('Backend API URL is not configured.');
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(`${API_BASE_URL}/api/v1/emulate/hex`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        hex,
        arch: opts.arch || 'x86-64',
        base_addr: opts.baseAddr || '0x401000',
        start_addr: opts.startAddr || null,
        max_steps: opts.maxSteps || 100,
        registers: opts.registers || {},
      }),
      signal: controller.signal,
    });
    if (!res.ok) {
      let detail = `Backend returned HTTP ${res.status}`;
      try {
        const body = await res.json();
        if (body?.detail) detail = body.detail;
      } catch {
        // ignore JSON parse failure
      }
      throw new Error(detail);
    }
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}
