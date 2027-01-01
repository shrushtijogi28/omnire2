import { ArrowRight } from 'lucide-react';

const PROBLEMS = [
  {
    num: '01',
    title: 'Fragmented tools',
    desc: 'Disassembler, debugger, emulator and scripts each live in their own world.',
  },
  {
    num: '02',
    title: 'Steep learning curve',
    desc: 'New analysts lose time on tooling before they ever reach the binary.',
  },
  {
    num: '03',
    title: 'Manual effort',
    desc: 'The same first-pass steps get redone by hand for every sample.',
  },
  {
    num: '04',
    title: 'No unified workflow',
    desc: 'Results sit in separate files, so teammates cannot build on each other’s work.',
  },
];

const USE_CASES = [
  { title: 'Malware analysis', desc: 'Triage suspicious samples without running them live.' },
  { title: 'CTF', desc: 'Get through crackmes and binary challenges faster.' },
  { title: 'IoT firmware', desc: 'Inspect firmware images and unusual architectures.' },
  { title: 'Vulnerability research', desc: 'Map code paths and see where to dig deeper.' },
  { title: 'Interoperability', desc: 'Understand undocumented protocols and file formats.' },
];

const DEMOS = [
  {
    label: 'DEMO 1',
    title: 'Small binary',
    sub: 'Static and dynamic analysis',
    items: ['Disassemble a crackme', 'Map the control flow', 'Emulate the check'],
  },
  {
    label: 'DEMO 2',
    title: 'Protocol trace',
    sub: 'Protocol and format reversing',
    items: ['Feed in sample messages', 'Infer basic message fields'],
  },
  {
    label: 'DEMO 3',
    title: 'New architecture',
    sub: 'The plugin system',
    items: ['Load a plugin for a custom VM', 'Disassemble a sample with it'],
  },
];

const RISKS = [
  {
    risk: 'Scope creep',
    mitigation: 'MVP frozen to one architecture (x86-64), one protocol and one plugin. Symbolic execution and deep IR lifting are left out on purpose.',
  },
  {
    risk: 'Performance',
    mitigation: 'Small, controlled samples and targeted emulation. Optimize after measuring.',
  },
  {
    risk: 'Legal: licensing',
    mitigation: 'Choose a GPL-compatible licence (GPLv2) and check every dependency.',
  },
  {
    risk: 'Ethical: safe use',
    mitigation: 'No live malware, our own safe samples only. AI suggestions need human approval. Built for authorized analysis.',
  },
];

const ROLE_AREAS = [
  'Core engine and plugins',
  'Static and dynamic backends',
  'Protocol and format logic',
  'CLI, UI/UX and demo',
  'AI assist and testing',
];

const TEAM_MEMBERS = [
  'Shrushti Jogi',
  'Pratiksha Gitte',
  'Abhay Kate',
  'Rohit Shinde',
  'Rajkanya Kalwarkar',
];

export default function OverviewView() {
  return (
    <div className="fade-in" style={{ display: 'flex', flexDirection: 'column', gap: '32px' }}>
      {/* Hero */}
      <div
        className="dock-panel"
        style={{
          gridTemplateColumns: '1fr',
          padding: '32px 34px',
          gap: '10px',
          background:
            'radial-gradient(ellipse 65% 110% at 88% 20%, rgba(49, 116, 255, 0.28), transparent 60%), linear-gradient(180deg, #1b1e26 0%, #14171d 100%)',
        }}
      >
        <div className="section-kicker" style={{ marginBottom: 2 }}>Hackathon Pitch · Team OmniRE</div>
        <h1 style={{ fontSize: 'clamp(36px, 4.4vw, 52px)', fontWeight: 800, letterSpacing: '-0.035em', lineHeight: 1.05 }}>
          <span>Omni</span>
          <span style={{ color: '#5c97ff' }}>RE</span>
        </h1>
        <p style={{ fontFamily: 'var(--font-display)', fontSize: '20px', fontWeight: 600, color: 'var(--text-primary)', marginTop: 4 }}>
          Reverse engineer anything, automatically.
        </p>
        <p style={{ color: 'var(--text-secondary)', fontSize: '14.5px' }}>
          Automate the first pass. You keep the judgment.
        </p>
      </div>

      {/* Problem */}
      <section style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
        <div>
          <div className="section-kicker">01 · Problem</div>
          <h2 style={{ fontSize: '22px', marginTop: 4 }}>Reverse engineering is slow before it is hard</h2>
        </div>
        <div className="four-grid">
          {PROBLEMS.map((p) => (
            <div className="surface surface-padded" key={p.num} style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
              <span className="mono" style={{ fontSize: '12px', color: 'var(--accent)', fontWeight: 600 }}>{p.num}</span>
              <h3 style={{ fontSize: '16px' }}>{p.title}</h3>
              <p style={{ fontSize: '13px', color: 'var(--text-secondary)' }}>{p.desc}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Idea Pipeline */}
      <section style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
        <div>
          <div className="section-kicker">02 · Idea</div>
          <h2 style={{ fontSize: '22px', marginTop: 4 }}>One open tool for everything you reverse</h2>
        </div>
        <div className="pipeline-flow">
          <div className="pipeline-node">
            <span className="pipeline-kicker">Input</span>
            <span className="pipeline-title">Anything to reverse</span>
            <span className="pipeline-desc">Binaries, firmware, protocols, file formats</span>
          </div>
          <div className="pipeline-arrow"><ArrowRight size={22} /></div>
          <div className="pipeline-node highlight">
            <span className="pipeline-kicker">OmniRE</span>
            <span className="pipeline-title">Automated first pass</span>
            <span className="pipeline-desc">Analyze, emulate, infer</span>
          </div>
          <div className="pipeline-arrow"><ArrowRight size={22} /></div>
          <div className="pipeline-node">
            <span className="pipeline-kicker">Output</span>
            <span className="pipeline-title">Your analysis</span>
            <span className="pipeline-desc">Your tools and your judgment</span>
          </div>
        </div>
        <div className="three-grid">
          <div className="surface surface-padded" style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
            <h3 style={{ fontSize: '16px' }}>Shared project database</h3>
            <p style={{ fontSize: '13px', color: 'var(--text-secondary)' }}>
              One place for findings, so results build on each other.
            </p>
            <span className="tag tag-amber" style={{ alignSelf: 'flex-start', marginTop: 2 }}>ROADMAP</span>
          </div>
          <div className="surface surface-padded" style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
            <h3 style={{ fontSize: '16px' }}>First-pass automation</h3>
            <p style={{ fontSize: '13px', color: 'var(--text-secondary)' }}>
              Routine steps run for you. You start from findings, not setup.
            </p>
          </div>
          <div className="surface surface-padded" style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
            <h3 style={{ fontSize: '16px' }}>Plugin extensible</h3>
            <p style={{ fontSize: '13px', color: 'var(--text-secondary)' }}>
              New architectures and analyses plug in without touching the core.
            </p>
          </div>
        </div>
      </section>

      {/* Demo Plan */}
      <section style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
        <div>
          <div className="section-kicker">03 · Demo Plan</div>
          <h2 style={{ fontSize: '22px', marginTop: 4 }}>Three demos, each with a backup</h2>
        </div>
        <div className="three-grid">
          {DEMOS.map((d) => (
            <div className="surface surface-padded" key={d.label} style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
              <span className="mono" style={{ fontSize: '11px', color: 'var(--accent)', fontWeight: 600 }}>{d.label}</span>
              <h3 style={{ fontSize: '17px' }}>{d.title}</h3>
              <p style={{ fontSize: '13px', color: 'var(--text-muted)' }}>{d.sub}</p>
              <ul style={{ margin: '4px 0 0', paddingLeft: '18px', fontSize: '13px', color: 'var(--text-secondary)', display: 'flex', flexDirection: 'column', gap: '4px' }}>
                {d.items.map((item) => <li key={item}>{item}</li>)}
              </ul>
            </div>
          ))}
        </div>
      </section>

      {/* Use Cases */}
      <section style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
        <div>
          <div className="section-kicker">04 · Use Cases</div>
          <h2 style={{ fontSize: '22px', marginTop: 4 }}>Who uses OmniRE, and for what</h2>
        </div>
        <div className="three-grid">
          {USE_CASES.map((u) => (
            <div className="surface surface-padded" key={u.title} style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
              <h3 style={{ fontSize: '16px' }}>{u.title}</h3>
              <p style={{ fontSize: '13px', color: 'var(--text-secondary)' }}>{u.desc}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Risks & Mitigations */}
      <section style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
        <div>
          <div className="section-kicker">05 · Risks</div>
          <h2 style={{ fontSize: '22px', marginTop: 4 }}>Risks we planned for</h2>
        </div>
        <div className="surface table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th style={{ width: '220px' }}>Risk</th>
                <th>Mitigation</th>
              </tr>
            </thead>
            <tbody>
              {RISKS.map((r) => (
                <tr key={r.risk}>
                  <td><strong>{r.risk}</strong></td>
                  <td>{r.mitigation}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Team */}
      <section style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
        <div>
          <div className="section-kicker">06 · Team</div>
          <h2 style={{ fontSize: '22px', marginTop: 4 }}>Five people, one focused build</h2>
        </div>
        <div className="split-grid">
          <div className="surface surface-padded" style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
            <h3 style={{ fontSize: '16px' }}>Presented By</h3>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px' }}>
              {TEAM_MEMBERS.map((name) => (
                <span className="tag tag-accent" key={name} style={{ fontSize: '12px', padding: '5px 11px' }}>
                  {name}
                </span>
              ))}
            </div>
            <p style={{ fontSize: '13px', color: 'var(--text-muted)', marginTop: 4 }}>
              Unified engineering: parallel prototyping, shared code reviews and integration testing.
            </p>
          </div>
          <div className="surface surface-padded" style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
            <h3 style={{ fontSize: '16px' }}>Workstreams</h3>
            <ul style={{ margin: 0, paddingLeft: '18px', fontSize: '13px', color: 'var(--text-secondary)', display: 'flex', flexDirection: 'column', gap: '5px' }}>
              {ROLE_AREAS.map((role) => <li key={role}>{role}</li>)}
            </ul>
          </div>
        </div>
      </section>
    </div>
  );
}
