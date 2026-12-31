// Session history persisted strictly in browser localStorage.
// Starts empty — only populated by real files uploaded and analyzed by the user.

const STORAGE_KEY = 'omnire_scan_history_v1';
const MAX_HISTORY_ITEMS = 40;

export function loadScanHistory() {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function saveScanEntry(entry) {
  try {
    const existing = loadScanHistory().filter((item) => item.id !== entry.id);
    const updated = [entry, ...existing].slice(0, MAX_HISTORY_ITEMS);
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(updated));
    return updated;
  } catch {
    // Quota exceeded — trim older entries safely
    try {
      const compact = {
        ...entry,
        strings: entry.strings ? entry.strings.slice(0, 60) : [],
      };
      const existing = loadScanHistory().slice(0, 10).filter((item) => item.id !== entry.id);
      const updated = [compact, ...existing];
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(updated));
      return updated;
    } catch {
      return loadScanHistory();
    }
  }
}

export function deleteScanEntry(id) {
  const updated = loadScanHistory().filter((item) => item.id !== id);
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(updated));
  } catch {
    // ignore storage errors
  }
  return updated;
}

export function clearScanHistory() {
  try {
    window.localStorage.removeItem(STORAGE_KEY);
  } catch {
    // ignore storage errors
  }
  return [];
}
