import { useState, useMemo, useCallback } from 'react';
import { Menu } from 'lucide-react';
import Sidebar, { NAV_GROUPS } from './components/Sidebar';
import ScannerView from './components/ScannerView';
import DisasmView from './components/DisasmView';
import ProtocolView from './components/ProtocolView';
import PluginsView from './components/PluginsView';
import HistoryView from './components/HistoryView';
import OverviewView from './components/OverviewView';
import { analyzeFile, clearCachedBytes } from './engine/fileAnalyzer';
import {
  loadScanHistory,
  saveScanEntry,
  deleteScanEntry,
  clearScanHistory,
} from './engine/storage';
import { getEngineStatus } from './engine/apiConfig';

export default function App() {
  const [activeView, setActiveView] = useState('scanner');
  const [mobileOpen, setMobileOpen] = useState(false);

  const [report, setReport] = useState(null);
  const [scanning, setScanning] = useState(false);
  const [progress, setProgress] = useState({ stage: '', percent: 0 });
  const [error, setError] = useState('');

  // Strictly real localStorage scan history (empty until user uploads real files)
  const [history, setHistory] = useState(() => loadScanHistory());

  const backendStatus = useMemo(() => getEngineStatus(), []);

  const handleSelectView = useCallback((viewId) => {
    setActiveView(viewId);
    window.scrollTo({ top: 0, behavior: 'auto' });
  }, []);

  const currentNav = useMemo(() => {
    for (const g of NAV_GROUPS) {
      const found = g.items.find((i) => i.id === activeView);
      if (found) return found;
    }
    return NAV_GROUPS[0].items[0];
  }, [activeView]);

  const handleFileSelected = useCallback(async (file) => {
    if (!file) return;
    setError('');
    setScanning(true);
    setProgress({ stage: 'Preparing file reader…', percent: 5 });
    try {
      const result = await analyzeFile(file, (p) => setProgress(p));
      setReport(result);
      const updated = saveScanEntry(result);
      setHistory(updated);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unexpected error while analyzing the file.');
    } finally {
      setScanning(false);
    }
  }, []);

  const handleClearReport = useCallback(() => {
    if (report) clearCachedBytes(report.id);
    setReport(null);
    setError('');
  }, [report]);

  const handleOpenHistoryEntry = useCallback((entry) => {
    setReport(entry);
    setError('');
    setActiveView('scanner');
    window.scrollTo({ top: 0, behavior: 'auto' });
  }, []);

  const handleDeleteHistoryEntry = useCallback(
    (id) => {
      const updated = deleteScanEntry(id);
      setHistory(updated);
      clearCachedBytes(id);
      if (report?.id === id) setReport(null);
    },
    [report]
  );

  const handleClearAllHistory = useCallback(() => {
    const updated = clearScanHistory();
    setHistory(updated);
    clearCachedBytes();
    setReport(null);
  }, []);

  return (
    <div className="app-shell">
      <Sidebar
        activeView={activeView}
        onSelect={setActiveView}
        historyCount={history.length}
        mobileOpen={mobileOpen}
        onCloseMobile={() => setMobileOpen(false)}
      />

      <div className="main-column">
        <header className="topbar">
          <div className="topbar-left">
            <button
              type="button"
              id="mobile-menu-toggle"
              className="mobile-menu-btn"
              onClick={() => setMobileOpen(true)}
              aria-label="Open navigation menu"
            >
              <Menu size={18} />
            </button>
            <span className="topbar-kicker">{currentNav.kicker}</span>
            <span className="topbar-sep">/</span>
            <span className="topbar-title">{currentNav.label}</span>
          </div>

          <div className="topbar-right">
            <span className={`tag ${backendStatus.connected ? 'tag-accent' : 'tag-amber'}`}>
              <span className={`status-dot ${backendStatus.connected ? 'green' : 'amber'}`} />
              {backendStatus.connected ? 'API Connected' : 'Local Triage Mode'}
            </span>
          </div>
        </header>

        <main className="page-content">
          {activeView === 'scanner' && (
            <ScannerView
              report={report}
              scanning={scanning}
              progress={progress}
              error={error}
              onFileSelected={handleFileSelected}
              onClearReport={handleClearReport}
              onNavigate={setActiveView}
            />
          )}

          {activeView === 'disasm' && (
            <DisasmView report={report} onNavigate={setActiveView} />
          )}

          {activeView === 'protocol' && (
            <ProtocolView
              report={report}
              scanning={scanning}
              onFileSelected={handleFileSelected}
            />
          )}

          {activeView === 'plugins' && <PluginsView />}

          {activeView === 'history' && (
            <HistoryView
              history={history}
              onOpenEntry={handleOpenHistoryEntry}
              onDeleteEntry={handleDeleteHistoryEntry}
              onClearAll={handleClearAllHistory}
              onNavigate={setActiveView}
            />
          )}

          {activeView === 'overview' && <OverviewView />}
        </main>
      </div>
    </div>
  );
}
