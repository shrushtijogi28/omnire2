import { useState } from 'react';
import { formatOffset, formatBytes } from '../engine/fileAnalyzer';

export default function EntropyChart({ entropy }) {
  const [hovered, setHovered] = useState(null);

  if (!entropy || !entropy.bins || entropy.bins.length === 0) {
    return (
      <div className="empty-state">
        <div className="empty-title">No byte distribution available</div>
        <div className="empty-desc">
          The uploaded file contains zero bytes, so no Shannon entropy profile could be computed.
        </div>
      </div>
    );
  }

  const width = 760;
  const height = 220;
  const padLeft = 42;
  const padRight = 14;
  const padTop = 18;
  const padBottom = 30;
  const innerW = width - padLeft - padRight;
  const innerH = height - padTop - padBottom;

  const bins = entropy.bins;
  const barGap = bins.length > 48 ? 1.5 : 3;
  const barW = Math.max(2, (innerW - barGap * (bins.length - 1)) / bins.length);

  const yFor = (val) => padTop + innerH - (val / 8) * innerH;

  const yTicks = [0, 2, 4, 6, 7, 8];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      <div className="three-grid">
        <div className="stat-card">
          <span className="stat-label">Overall Entropy</span>
          <span className={`stat-value ${entropy.overall >= 7.0 ? 'amber' : 'accent'}`}>
            {entropy.overall.toFixed(3)}
          </span>
          <span className="stat-note">bits per byte (range 0.000 – 8.000)</span>
        </div>
        <div className="stat-card">
          <span className="stat-label">Region Range</span>
          <span className="stat-value">
            {entropy.minBin.toFixed(2)} – {entropy.maxBin.toFixed(2)}
          </span>
          <span className="stat-note">across {bins.length} equal byte bins</span>
        </div>
        <div className="stat-card">
          <span className="stat-label">High-Entropy Bins</span>
          <span className={`stat-value ${entropy.highEntropyBinCount > 0 ? 'amber' : ''}`}>
            {entropy.highEntropyBinCount} / {bins.length}
          </span>
          <span className="stat-note">regions at or above 7.0 bits/byte</span>
        </div>
      </div>

      <div className="entropy-chart-wrap" onMouseLeave={() => setHovered(null)}>
        <svg
          viewBox={`0 0 ${width} ${height}`}
          style={{ width: '100%', height: 'auto', display: 'block', overflow: 'visible' }}
          role="img"
          aria-label={`Shannon entropy chart across ${bins.length} file regions`}
        >
          {/* Grid lines */}
          {yTicks.map((tick) => {
            const y = yFor(tick);
            const isThreshold = tick === 7;
            return (
              <g key={tick}>
                <line
                  x1={padLeft}
                  y1={y}
                  x2={width - padRight}
                  y2={y}
                  stroke={isThreshold ? 'rgba(245, 185, 66, 0.45)' : 'rgba(238, 242, 244, 0.08)'}
                  strokeDasharray={isThreshold ? '4 4' : undefined}
                  strokeWidth={1}
                />
                <text
                  x={padLeft - 8}
                  y={y + 4}
                  textAnchor="end"
                  fill={isThreshold ? '#f5b942' : '#708191'}
                  fontSize="10.5"
                  fontFamily="JetBrains Mono, monospace"
                >
                  {tick.toFixed(0)}
                </text>
              </g>
            );
          })}

          {/* Threshold label */}
          <text
            x={width - padRight}
            y={yFor(7) - 5}
            textAnchor="end"
            fill="#f5b942"
            fontSize="9.5"
            fontFamily="JetBrains Mono, monospace"
            opacity="0.9"
          >
            7.0 packed / compressed threshold
          </text>

          {/* Bars */}
          {bins.map((bin, idx) => {
            const x = padLeft + idx * (barW + barGap);
            const barH = Math.max(1.5, (bin.entropy / 8) * innerH);
            const y = padTop + innerH - barH;
            const isHigh = bin.entropy >= 7.0;
            const isActive = hovered?.index === idx;
            return (
              <rect
                key={bin.index}
                x={x}
                y={y}
                width={barW}
                height={barH}
                rx={1.5}
                fill={
                  isHigh
                    ? isActive ? '#fcd074' : '#f5b942'
                    : isActive ? '#5df2b8' : '#2ee59d'
                }
                opacity={hovered && !isActive ? 0.45 : isHigh ? 0.92 : 0.78}
                style={{ cursor: 'crosshair', transition: 'opacity 120ms ease' }}
                onMouseEnter={() => setHovered({ ...bin, xPct: ((x + barW / 2) / width) * 100 })}
              />
            );
          })}

          {/* X-axis endpoints */}
          <text
            x={padLeft}
            y={height - 8}
            fill="#708191"
            fontSize="10.5"
            fontFamily="JetBrains Mono, monospace"
          >
            {formatOffset(bins[0].startOffset, 6)}
          </text>
          <text
            x={width - padRight}
            y={height - 8}
            textAnchor="end"
            fill="#708191"
            fontSize="10.5"
            fontFamily="JetBrains Mono, monospace"
          >
            {formatOffset(bins[bins.length - 1].endOffset, 6)}
          </text>
        </svg>

        {hovered && (
          <div
            className="entropy-tooltip"
            style={{
              left: `clamp(12px, calc(${hovered.xPct}% - 90px), calc(100% - 210px))`,
              top: '12px',
            }}
          >
            <div style={{ color: hovered.entropy >= 7.0 ? 'var(--amber)' : 'var(--accent)', fontWeight: 600 }}>
              {hovered.entropy.toFixed(3)} bits/byte
            </div>
            <div style={{ color: 'var(--text-secondary)', marginTop: 2 }}>
              {formatOffset(hovered.startOffset, 6)} – {formatOffset(hovered.endOffset, 6)}
            </div>
            <div style={{ color: 'var(--text-muted)' }}>
              Region size: {formatBytes(hovered.size)}
            </div>
          </div>
        )}
      </div>

      <p style={{ fontSize: '12.5px', color: 'var(--text-muted)' }}>
        Shannon entropy measures byte randomness. Values below 5.0 usually indicate text, padding, or simple code; 5.0–7.0 indicates dense compiled code or structured assets; values above 7.0 often indicate compression, encryption, or packing. High entropy alone is not proof of malware.
      </p>
    </div>
  );
}
