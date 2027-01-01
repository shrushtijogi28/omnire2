import { useState, useCallback, useRef, useEffect } from 'react';
import Sidebar from './components/Sidebar';
import ScannerView from './components/ScannerView';
import DisasmView from './components/DisasmView';
import ProtocolView from './components/ProtocolView';
import PluginsView from './components/PluginsView';
import HistoryView from './components/HistoryView';
import OverviewView from './components/OverviewView';
import { analyzeFile, clearCachedBytes } from './engine/fileAnalyzer';
import {
  checkBackendHealth,
  isBackendConfigured,
  runBackendMalwareAnalysis,
} from './engine/apiConfig';
import {
  loadScanHistory,
  saveScanEntry,
  deleteScanEntry,
  clearScanHistory,
} from './engine/storage';

export default function App() {
  const [activeView, setActiveView] = useState('scanner');
  const [mobileOpen, setMobileOpen] = useState(false);

  const [report, setReport] = useState(null);
  const [scanning, setScanning] = useState(false);
  const [backendScanning, setBackendScanning] = useState(false);
  const [backendError, setBackendError] = useState('');
  const [backendHealth, setBackendHealth] = useState(null);
  const [progress, setProgress] = useState({ stage: '', percent: 0 });
  const [error, setError] = useState('');
  const [autoDisasmNonce, setAutoDisasmNonce] = useState(0);

  // Strictly real localStorage scan history (empty until user uploads real files)
  const [history, setHistory] = useState(() => loadScanHistory());

  const quickFileInputRef = useRef(null);

  // Live backend health check on startup
  useEffect(() => {
    let active = true;
    checkBackendHealth().then((health) => {
      if (active) setBackendHealth(health);
    });
    return () => {
      active = false;
    };
  }, []);

  const handleSelectView = useCallback((viewId) => {
    setActiveView(viewId);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }, []);

  const handleFileSelected = useCallback(async (file) => {
    if (!file) return;
    setError('');
    setBackendError('');
    setScanning(true);
    setProgress({ stage: 'Preparing file reader…', percent: 5 });

    let result = null;
    try {
      result = await analyzeFile(file, (p) => setProgress(p));
      setReport(result);
      const updated = saveScanEntry(result);
      setHistory(updated);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unexpected error while analyzing the file.');
      setScanning(false);
      return;
    } finally {
      setScanning(false);
    }

    // Run real offline backend YARA & PE/ELF heuristics if configured
    if (isBackendConfigured() && result) {
      setBackendScanning(true);
      try {
        const backendAnalysis = await runBackendMalwareAnalysis(file);
        const enriched = { ...result, backendAnalysis };
        setReport(enriched);
        const updated = saveScanEntry(enriched);
        setHistory(updated);
        // Refresh health indicator if backend came online
        checkBackendHealth().then((health) => setBackendHealth(health));
      } catch (err) {
        setBackendError(
          err instanceof Error ? err.message : 'Could not reach the backend analysis API.'
        );
      } finally {
        setBackendScanning(false);
      }
    }
  }, []);

  const handleQuickScan = useCallback(() => {
    setActiveView('scanner');
    quickFileInputRef.current?.click();
  }, []);

  const handleClearReport = useCallback(() => {
    if (report) clearCachedBytes(report.id);
    setReport(null);
    setError('');
    setBackendError('');
  }, [report]);

  const handleOpenInDisasm = useCallback(() => {
    setAutoDisasmNonce((n) => n + 1);
    setActiveView('disasm');
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }, []);

  const handleOpenHistoryEntry = useCallback((entry) => {
    setReport(entry);
    setError('');
    setBackendError('');
    setActiveView('scanner');
    window.scrollTo({ top: 0, behavior: 'smooth' });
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
      <input
        ref={quickFileInputRef}
        id="global-quick-file-input"
        type="file"
        style={{ display: 'none' }}
        onChange={(e) => {
          const file = e.target.files?.[0];
          if (file) {
            setActiveView('scanner');
            handleFileSelected(file);
          }
          e.target.value = '';
        }}
        aria-label="Quick scan file input"
      />

      <Sidebar
        activeView={activeView}
        onSelect={handleSelectView}
        historyCount={history.length}
        mobileOpen={mobileOpen}
        onOpenMobile={() => setMobileOpen(true)}
        onCloseMobile={() => setMobileOpen(false)}
        onQuickScan={handleQuickScan}
        backendHealth={backendHealth}
      />

      <main className="page-content">
        {activeView === 'scanner' && (
          <ScannerView
            report={report}
            scanning={scanning}
            backendScanning={backendScanning}
            backendError={backendError}
            backendHealth={backendHealth}
            progress={progress}
            error={error}
            onFileSelected={handleFileSelected}
            onClearReport={handleClearReport}
            onNavigate={handleSelectView}
            onOpenInDisasm={handleOpenInDisasm}
          />
        )}

        {activeView === 'disasm' && (
          <DisasmView
            report={report}
            backendHealth={backendHealth}
            autoDisasmNonce={autoDisasmNonce}
            onNavigate={handleSelectView}
          />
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
            onNavigate={handleSelectView}
          />
        )}

        {activeView === 'overview' && <OverviewView />}
      </main>

      <footer className="app-footer">
        <span>OmniRE · Frontend v0.1 · Local static triage + Offline YARA backend</span>
        <span className="mono" style={{ fontSize: 11 }}>Team OmniRE · GPLv2 Target</span>
      </footer>
    </div>
  );
}
