import {
  ShieldAlert,
  Cpu,
  Network,
  Puzzle,
  History,
  Layers,
  Menu,
  X,
  ArrowRight,
} from 'lucide-react';
import { getEngineStatus } from '../engine/apiConfig';

const NAV_GROUPS = [
  {
    label: 'Analysis',
    items: [
      { id: 'scanner', label: 'Scanner', icon: ShieldAlert, kicker: '01 · TRIAGE' },
      { id: 'disasm', label: 'Disassembly', icon: Cpu, kicker: '02 · STATIC & EMULATION' },
      { id: 'protocol', label: 'Protocol', icon: Network, kicker: '03 · FORMAT REVERSING' },
    ],
  },
  {
    label: 'Workspace',
    items: [
      { id: 'plugins', label: 'Plugins', icon: Puzzle, kicker: '04 · EXTENSIBILITY' },
      { id: 'history', label: 'History', icon: History, kicker: '05 · SESSION DB', badgeKey: 'historyCount' },
    ],
  },
  {
    label: 'Platform',
    items: [
      { id: 'overview', label: 'Overview', icon: Layers, kicker: '06 · OMNIRE DECK' },
    ],
  },
];

const FLAT_NAV_ITEMS = NAV_GROUPS.flatMap((g) => g.items);

export default function Sidebar({
  activeView,
  onSelect,
  historyCount,
  mobileOpen,
  onOpenMobile,
  onCloseMobile,
  onQuickScan,
  backendHealth,
}) {
  const status = getEngineStatus(backendHealth);

  return (
    <>
      <header className="pill-header" role="banner">
        <div className="pill-header-inner">
          <div className="pill-nav-cluster">
            <button
              type="button"
              id="mobile-menu-toggle"
              className="mobile-menu-btn"
              onClick={onOpenMobile}
              aria-label="Open navigation menu"
              style={{ marginRight: 10 }}
            >
              <Menu size={18} />
            </button>

            <button
              type="button"
              id="nav-brand-home"
              className="brand-bubble"
              onClick={() => {
                onSelect('scanner');
                onCloseMobile();
              }}
              aria-label="OmniRE Home"
            >
              <span className="brand-omni">Omni</span>
              <span className="brand-re">RE</span>
            </button>

            <nav className="glass-nav-pill" aria-label="Primary Navigation">
              {FLAT_NAV_ITEMS.map((item) => {
                const active = activeView === item.id;
                const badgeVal =
                  item.badgeKey === 'historyCount' && historyCount > 0 ? historyCount : null;
                return (
                  <button
                    key={item.id}
                    type="button"
                    id={`nav-${item.id}`}
                    className={`pill-nav-link ${active ? 'active' : ''}`}
                    onClick={() => {
                      onSelect(item.id);
                      onCloseMobile();
                    }}
                    aria-current={active ? 'page' : undefined}
                  >
                    <span>{item.label}</span>
                    {badgeVal !== null && <span className="nav-badge">{badgeVal}</span>}
                  </button>
                );
              })}
            </nav>
          </div>

          <div className="header-actions">
            <span className="mode-indicator" title={status.label}>
              <span className={`status-dot ${status.connected ? 'green' : 'amber'}`} />
              <span>{status.connected ? 'API Connected' : 'Local Triage'}</span>
            </span>

            <button
              type="button"
              id="header-quick-scan-btn"
              className="cta-outline-pill"
              onClick={onQuickScan}
              aria-label="Scan a file"
            >
              <span className="cta-label">Scan file</span>
              <span className="arrow-circle" aria-hidden="true">
                <ArrowRight size={13} strokeWidth={2.5} />
              </span>
            </button>
          </div>
        </div>
      </header>

      {/* Mobile slide-out drawer */}
      <div
        className={`mobile-drawer-backdrop ${mobileOpen ? 'open' : ''}`}
        onClick={onCloseMobile}
        aria-hidden="true"
      />
      <aside className={`mobile-drawer ${mobileOpen ? 'open' : ''}`} aria-label="Mobile Navigation">
        <div className="mobile-drawer-head">
          <button
            type="button"
            className="brand-bubble"
            onClick={() => {
              onSelect('scanner');
              onCloseMobile();
            }}
          >
            <span className="brand-omni">Omni</span>
            <span className="brand-re">RE</span>
          </button>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={onCloseMobile}
            aria-label="Close navigation menu"
          >
            <X size={18} />
          </button>
        </div>

        <nav className="mobile-drawer-nav">
          {FLAT_NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeView === item.id;
            const badgeVal =
              item.badgeKey === 'historyCount' && historyCount > 0 ? historyCount : null;
            return (
              <button
                key={item.id}
                type="button"
                className={`mobile-drawer-item ${active ? 'active' : ''}`}
                onClick={() => {
                  onSelect(item.id);
                  onCloseMobile();
                }}
              >
                <span className="mobile-drawer-item-left">
                  <Icon size={17} strokeWidth={1.9} />
                  <span>{item.label}</span>
                </span>
                {badgeVal !== null && <span className="nav-badge">{badgeVal}</span>}
              </button>
            );
          })}
        </nav>

        <div style={{ marginTop: 'auto', display: 'flex', flexDirection: 'column', gap: 10 }}>
          <div className="surface-elevated" style={{ padding: '12px 14px', fontSize: 12 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontWeight: 600, marginBottom: 4 }}>
              <span className={`status-dot ${status.connected ? 'green' : 'amber'}`} />
              <span>{status.connected ? 'Backend Connected' : 'Local Triage Mode'}</span>
            </div>
            <div style={{ color: 'var(--text-muted)', lineHeight: 1.4 }}>
              Client-side static inspection runs in your browser with zero fake data.
            </div>
          </div>
          <div style={{ display: 'flex', justifyContent: 'space-between', fontFamily: 'var(--font-mono)', fontSize: 10.5, color: 'var(--text-muted)', padding: '0 4px' }}>
            <span>Frontend v0.1</span>
            <span>GPLv2 Target</span>
          </div>
        </div>
      </aside>
    </>
  );
}
