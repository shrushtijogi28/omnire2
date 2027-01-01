import { useMemo, useState, useRef } from 'react';
import { ZoomIn, ZoomOut, RotateCcw, Terminal, Play } from 'lucide-react';

const NODE_WIDTH = 296;
const HEADER_HEIGHT = 30;
const LINE_HEIGHT = 18;
const PAD_BOTTOM = 10;
const LEVEL_GAP_Y = 64;
const COL_GAP_X = 46;
const CANVAS_PAD = 40;

const EDGE_COLORS = {
  true: '#34d399',        // conditional branch taken (emerald)
  false: '#f0512a',       // conditional branch not taken (coral)
  uncond: '#4e8bff',      // unconditional jump (electric blue)
  fallthrough: '#7384a8', // sequential fall-through (slate)
};

function computeLayout(cfg) {
  const nodes = cfg?.nodes || [];
  const edges = cfg?.edges || [];
  if (nodes.length === 0) {
    return { positioned: [], edges: [], width: 400, height: 200 };
  }

  const nodeMap = new Map();
  const adj = new Map();
  for (const n of nodes) {
    const shownLines = Math.min(n.instructions.length, 14);
    const extraLine = n.instructions.length > 14 ? 1 : 0;
    const height = HEADER_HEIGHT + (shownLines + extraLine) * LINE_HEIGHT + PAD_BOTTOM;
    nodeMap.set(n.id, {
      ...n,
      width: NODE_WIDTH,
      height,
      shownLines,
      truncatedCount: Math.max(0, n.instructions.length - 14),
    });
    adj.set(n.id, []);
  }
  for (const e of edges) {
    if (adj.has(e.from) && nodeMap.has(e.to)) {
      adj.get(e.from).push(e.to);
    }
  }

  const level = new Map();
  const queue = [nodes[0].id];
  level.set(nodes[0].id, 0);

  while (queue.length > 0) {
    const cur = queue.shift();
    const curLvl = level.get(cur);
    for (const nxt of adj.get(cur) || []) {
      if (!level.has(nxt)) {
        level.set(nxt, curLvl + 1);
        queue.push(nxt);
      }
    }
  }

  let maxAssigned = Math.max(0, ...level.values());
  for (const n of nodes) {
    if (!level.has(n.id)) {
      maxAssigned += 1;
      level.set(n.id, maxAssigned);
    }
  }

  const rows = new Map();
  for (const n of nodes) {
    const l = level.get(n.id);
    if (!rows.has(l)) rows.set(l, []);
    rows.get(l).push(nodeMap.get(n.id));
  }

  const sortedLevels = [...rows.keys()].sort((a, b) => a - b);
  let maxRowWidth = 0;
  for (const l of sortedLevels) {
    const row = rows.get(l);
    const w = row.length * NODE_WIDTH + Math.max(0, row.length - 1) * COL_GAP_X;
    if (w > maxRowWidth) maxRowWidth = w;
  }

  const positioned = [];
  const posById = new Map();
  let curY = CANVAS_PAD;

  for (const l of sortedLevels) {
    const row = rows.get(l);
    const rowWidth = row.length * NODE_WIDTH + Math.max(0, row.length - 1) * COL_GAP_X;
    let curX = CANVAS_PAD + (maxRowWidth - rowWidth) / 2;
    let maxRowH = 0;

    for (const item of row) {
      const placed = { ...item, x: curX, y: curY, level: l };
      positioned.push(placed);
      posById.set(item.id, placed);
      curX += NODE_WIDTH + COL_GAP_X;
      if (item.height > maxRowH) maxRowH = item.height;
    }
    curY += maxRowH + LEVEL_GAP_Y;
  }

  const width = maxRowWidth + CANVAS_PAD * 2;
  const height = curY + CANVAS_PAD - LEVEL_GAP_Y;

  const laidEdges = edges
    .filter((e) => posById.has(e.from) && posById.has(e.to))
    .map((e, idx) => {
      const src = posById.get(e.from);
      const dst = posById.get(e.to);

      let srcX = src.x + src.width / 2;
      if (e.type === 'true') srcX = src.x + src.width * 0.32;
      if (e.type === 'false') srcX = src.x + src.width * 0.68;
      const srcY = src.y + src.height;

      const dstX = dst.x + dst.width / 2;
      const dstY = dst.y;

      let d;
      let labelX;
      let labelY;

      if (src.id === dst.id) {
        const rx = src.x + src.width + 36;
        d = `M ${src.x + src.width} ${src.y + src.height * 0.72} C ${rx} ${src.y + src.height * 0.72}, ${rx} ${src.y + 22}, ${src.x + src.width} ${src.y + 22}`;
        labelX = rx - 6;
        labelY = src.y + src.height * 0.5;
      } else if (dstY < srcY) {
        const goRight = srcX >= width / 2;
        const laneX = goRight
          ? Math.max(src.x + src.width, dst.x + dst.width) + 38
          : Math.min(src.x, dst.x) - 38;
        d = `M ${srcX} ${srcY} C ${srcX} ${srcY + 26}, ${laneX} ${srcY + 12}, ${laneX} ${(srcY + dstY) / 2} S ${dstX} ${dstY - 26}, ${dstX} ${dstY}`;
        labelX = laneX;
        labelY = (srcY + dstY) / 2;
      } else {
        const midY = (srcY + dstY) / 2;
        d = `M ${srcX} ${srcY} C ${srcX} ${midY}, ${dstX} ${midY}, ${dstX} ${dstY}`;
        labelX = (srcX + dstX) / 2;
        labelY = midY;
      }

      return { ...e, id: `${e.from}-${e.to}-${e.type}-${idx}`, d, labelX, labelY };
    });

  return { positioned, edges: laidEdges, width, height };
}

export default function CfgGraph({
  cfg,
  selectedBlockId,
  onSelectBlock,
  onOpenBlockInDisasm,
  onEmulateFromBlock,
}) {
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const dragRef = useRef(null);

  const layout = useMemo(() => computeLayout(cfg), [cfg]);
  const selectedBlock = layout.positioned.find((n) => n.id === selectedBlockId) || null;

  if (!cfg || layout.positioned.length === 0) {
    return (
      <div className="empty-state">
        <div className="empty-title">No control-flow graph available</div>
        <div className="empty-desc">
          Disassemble a binary or hex snippet to construct basic blocks and branch edges.
        </div>
      </div>
    );
  }

  const handlePointerDown = (e) => {
    if (e.target.closest('.cfg-node-group')) return;
    dragRef.current = { startX: e.clientX, startY: e.clientY, origX: pan.x, origY: pan.y };
  };

  const handlePointerMove = (e) => {
    if (!dragRef.current) return;
    setPan({
      x: dragRef.current.origX + (e.clientX - dragRef.current.startX),
      y: dragRef.current.origY + (e.clientY - dragRef.current.startY),
    });
  };

  const handlePointerUp = () => {
    dragRef.current = null;
  };

  const resetView = () => {
    setZoom(1);
    setPan({ x: 0, y: 0 });
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
      <div className="cfg-toolbar">
        <div className="cfg-legend">
          <span className="cfg-legend-item">
            <span className="cfg-legend-dot" style={{ background: EDGE_COLORS.uncond }} /> Jump (JMP)
          </span>
          <span className="cfg-legend-item">
            <span className="cfg-legend-dot" style={{ background: EDGE_COLORS.true }} /> Taken (T)
          </span>
          <span className="cfg-legend-item">
            <span className="cfg-legend-dot" style={{ background: EDGE_COLORS.false }} /> Not Taken (F)
          </span>
          <span className="cfg-legend-item">
            <span className="cfg-legend-dot" style={{ background: EDGE_COLORS.fallthrough }} /> Fallthrough
          </span>
          {cfg.unreachable_count > 0 && (
            <span className="tag tag-amber" style={{ fontSize: '10.5px', padding: '1px 7px' }}>
              {cfg.unreachable_count} unreachable block(s)
            </span>
          )}
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => setZoom((z) => Math.max(0.4, Math.round((z - 0.15) * 100) / 100))}
            aria-label="Zoom out CFG"
          >
            <ZoomOut size={14} />
          </button>
          <span className="mono" style={{ fontSize: '12px', color: 'var(--text-secondary)', minWidth: '46px', textAlign: 'center' }}>
            {Math.round(zoom * 100)}%
          </span>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => setZoom((z) => Math.min(2.2, Math.round((z + 0.15) * 100) / 100))}
            aria-label="Zoom in CFG"
          >
            <ZoomIn size={14} />
          </button>
          <button type="button" className="btn btn-ghost btn-sm" onClick={resetView} title="Reset zoom and pan">
            <RotateCcw size={14} /> Reset
          </button>
        </div>
      </div>

      {/* Selected Basic Block Action Bar */}
      {selectedBlock && (
        <div
          className="surface-elevated"
          style={{
            padding: '10px 14px',
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            flexWrap: 'wrap',
            gap: 10,
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', fontSize: 12.5 }}>
            <strong className="mono" style={{ color: '#7cb0ff' }}>BB{selectedBlock.index}</strong>
            <span className="mono" style={{ color: 'var(--text-secondary)' }}>
              {selectedBlock.start_addr} – {selectedBlock.end_addr} ({selectedBlock.instructions.length} insn)
            </span>
            {selectedBlock.is_entry && <span className="tag tag-accent" style={{ fontSize: 10, padding: '1px 6px' }}>ENTRY</span>}
            {selectedBlock.is_exit && <span className="tag tag-coral" style={{ fontSize: 10, padding: '1px 6px' }}>EXIT (RET)</span>}
            {selectedBlock.indirect_branch && <span className="tag tag-amber" style={{ fontSize: 10, padding: '1px 6px' }}>INDIRECT</span>}
            {selectedBlock.unreachable && <span className="tag tag-amber" style={{ fontSize: 10, padding: '1px 6px' }}>UNREACHABLE</span>}
          </div>

          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            {onOpenBlockInDisasm && (
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => onOpenBlockInDisasm(selectedBlock)}
              >
                <Terminal size={13} /> View in Disassembly
              </button>
            )}
            {onEmulateFromBlock && (
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => onEmulateFromBlock(selectedBlock)}
              >
                <Play size={13} /> Emulate from {selectedBlock.start_addr}
              </button>
            )}
          </div>
        </div>
      )}

      <div
        className="cfg-canvas"
        onPointerDown={handlePointerDown}
        onPointerMove={handlePointerMove}
        onPointerUp={handlePointerUp}
        onPointerLeave={handlePointerUp}
      >
        <svg
          width="100%"
          height="520"
          viewBox={`0 0 ${Math.max(layout.width, 640)} ${Math.max(layout.height, 420)}`}
          style={{ display: 'block', touchAction: 'none' }}
          role="img"
          aria-label={`Control-flow graph with ${cfg.block_count} basic blocks and ${cfg.edge_count} edges`}
        >
          <defs>
            {Object.entries(EDGE_COLORS).map(([type, color]) => (
              <marker
                key={type}
                id={`arrow-${type}`}
                viewBox="0 0 10 10"
                refX="8.5"
                refY="5"
                markerWidth="6.5"
                markerHeight="6.5"
                orient="auto-start-reverse"
              >
                <path d="M 0 1.2 L 9 5 L 0 8.8 z" fill={color} />
              </marker>
            ))}
          </defs>

          <g transform={`translate(${pan.x}, ${pan.y}) scale(${zoom})`}>
            {/* Directed edges */}
            {layout.edges.map((e) => {
              const color = EDGE_COLORS[e.type] || EDGE_COLORS.fallthrough;
              const isRelated =
                !selectedBlockId || e.from === selectedBlockId || e.to === selectedBlockId;
              return (
                <g key={e.id} opacity={isRelated ? 1 : 0.22}>
                  <path
                    d={e.d}
                    fill="none"
                    stroke={color}
                    strokeWidth={selectedBlockId && isRelated ? 2.6 : 1.9}
                    strokeDasharray={e.type === 'false' ? '5 4' : undefined}
                    markerEnd={`url(#arrow-${e.type})`}
                  />
                  {e.label && (
                    <g transform={`translate(${e.labelX}, ${e.labelY})`}>
                      <rect
                        x={e.label.length > 1 ? -15 : -9}
                        y={-9}
                        width={e.label.length > 1 ? 30 : 18}
                        height={16}
                        rx={4}
                        fill="#060e22"
                        stroke={color}
                        strokeWidth={1}
                      />
                      <text
                        textAnchor="middle"
                        y={2.8}
                        fill={color}
                        fontSize="9"
                        fontWeight="700"
                        fontFamily="JetBrains Mono, monospace"
                      >
                        {e.label}
                      </text>
                    </g>
                  )}
                </g>
              );
            })}

            {/* Basic block nodes */}
            {layout.positioned.map((node) => {
              const isSelected = selectedBlockId === node.id;
              const headerFill = isSelected
                ? 'rgba(49, 116, 255, 0.44)'
                : node.is_entry
                  ? 'rgba(49, 116, 255, 0.24)'
                  : node.is_exit
                    ? 'rgba(240, 81, 42, 0.16)'
                    : 'rgba(255, 255, 255, 0.05)';
              const strokeColor = isSelected
                ? '#6ea6ff'
                : node.unreachable
                  ? 'rgba(245, 184, 46, 0.48)'
                  : node.is_entry
                    ? 'rgba(78, 139, 255, 0.55)'
                    : 'rgba(214, 226, 255, 0.18)';
              const badgeText = node.is_entry
                ? `BB${node.index} · ENTRY`
                : node.is_exit
                  ? `BB${node.index} · RET`
                  : node.unreachable
                    ? `BB${node.index} · UNREACH`
                    : `BB${node.index}`;

              return (
                <g
                  key={node.id}
                  className="cfg-node-group"
                  transform={`translate(${node.x}, ${node.y})`}
                  onClick={() => onSelectBlock?.(node)}
                  style={{ cursor: 'pointer' }}
                >
                  <rect
                    width={node.width}
                    height={node.height}
                    rx={10}
                    fill="#091229"
                    stroke={strokeColor}
                    strokeWidth={isSelected ? 2 : 1.1}
                    strokeDasharray={node.unreachable ? '4 3' : undefined}
                  />
                  <rect width={node.width} height={HEADER_HEIGHT} rx={10} fill={headerFill} />
                  <rect y={HEADER_HEIGHT - 10} width={node.width} height={10} fill={headerFill} />
                  <line x1={0} y1={HEADER_HEIGHT} x2={node.width} y2={HEADER_HEIGHT} stroke="rgba(214, 226, 255, 0.12)" />

                  <text x={10} y={19} fill="#dce8ff" fontSize="11" fontWeight="600" fontFamily="JetBrains Mono, monospace">
                    {node.label.length > 20 ? node.label.slice(0, 19) + '…' : node.label}
                  </text>
                  <text
                    x={node.width - 10}
                    y={19}
                    textAnchor="end"
                    fill={node.is_exit ? '#ff9c82' : node.unreachable ? '#f5b82e' : '#7eaaff'}
                    fontSize="9.5"
                    fontWeight="600"
                    fontFamily="JetBrains Mono, monospace"
                  >
                    {badgeText}
                  </text>

                  {node.instructions.slice(0, node.shownLines).map((ins, i) => {
                    const y = HEADER_HEIGHT + 16 + i * LINE_HEIGHT;
                    const mnemColor =
                      ins.kind === 'ret'
                        ? '#ff9c82'
                        : ins.kind === 'cond_jump' || ins.kind === 'jump'
                          ? '#f5b82e'
                          : ins.kind === 'call'
                            ? '#34d399'
                            : '#7cb0ff';
                    const opText = ins.op_str.length > 20 ? ins.op_str.slice(0, 19) + '…' : ins.op_str;
                    return (
                      <g key={ins.address}>
                        <text x={10} y={y} fill="#6c7ea6" fontSize="10" fontFamily="JetBrains Mono, monospace">
                          {ins.address.slice(2).slice(-6)}
                        </text>
                        <text x={60} y={y} fill={mnemColor} fontSize="10.6" fontWeight="600" fontFamily="JetBrains Mono, monospace">
                          {ins.mnemonic}
                        </text>
                        <text x={122} y={y} fill="#e7eeff" fontSize="10.4" fontFamily="JetBrains Mono, monospace">
                          {opText}
                        </text>
                      </g>
                    );
                  })}

                  {node.truncatedCount > 0 && (
                    <text x={10} y={HEADER_HEIGHT + 16 + node.shownLines * LINE_HEIGHT} fill="#7384a8" fontSize="10" fontFamily="JetBrains Mono, monospace">
                      … +{node.truncatedCount} more instruction(s)
                    </text>
                  )}
                </g>
              );
            })}
          </g>
        </svg>
      </div>

      <p style={{ fontSize: '12px', color: 'var(--text-muted)' }}>
        Drag empty background to pan, click any basic block to highlight its connected edges, jump back to the assembly listing, or start safe emulation right at that block.
      </p>
    </div>
  );
}
