// Backend integration contract for OmniRE.
// Set VITE_API_BASE_URL in .env once the backend analysis server is ready.

export const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL || '').trim().replace(/\/+$/, '');

export const isBackendConfigured = () => API_BASE_URL.length > 0;

export const BACKEND_ENGINES = [
  {
    id: 'av-signatures',
    name: 'Signature & Malware Engine',
    category: 'Detection',
    endpoint: '/api/v1/scan/signatures',
    description: 'Multi-engine malware signature lookup and hash reputation check.',
  },
  {
    id: 'yara',
    name: 'YARA Rule Scanner',
    category: 'Detection',
    endpoint: '/api/v1/scan/yara',
    description: 'Pattern-based rule matching for known packers, droppers, and artifacts.',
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
    id: 'ai-triage',
    name: 'AI-Assisted Triage',
    category: 'Synthesis',
    endpoint: '/api/v1/ai/summarize',
    description: 'Human-approved analyst suggestions and function/indicator summaries.',
  },
];

export function getEngineStatus() {
  if (!isBackendConfigured()) {
    return {
      connected: false,
      label: 'Frontend only · Backend not connected',
      state: 'not_configured',
    };
  }
  return {
    connected: false,
    label: `Configured (${API_BASE_URL}) · Standby`,
    state: 'configured_unverified',
  };
}
