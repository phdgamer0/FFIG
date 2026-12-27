// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Yazdan Samari
import { memo, useCallback, useLayoutEffect, useMemo, useRef, useState, useSyncExternalStore } from 'react';
import { store, childrenOf, nodePath, statusClass, formatSize, type Filter, type TNode } from './store';

// Every row is the same height, which is what lets the view work out which
// rows are on screen from the scroll offset alone and draw only those.
const ROW_HEIGHT = 26;
const OVERSCAN = 12;

const Row = memo(function Row({
  node, top, selected, onSelect, onToggle,
}: {
  node: TNode;
  top: number;
  selected: boolean;
  onSelect: (n: TNode) => void;
  onToggle: (n: TNode) => void;
  // Not read, but a changed value re-renders the row after its node mutates.
  version: number;
}) {
  const isDir = node.dir !== null;
  const cls = statusClass(node.status);
  const guides = [];
  for (let i = 1; i < node.depth; i++) guides.push(<span key={i} className="tree-guide" />);

  return (
    <div
      className={`tree-row${selected ? ' selected' : ''}${node.status ? '' : ' ghost'}`}
      style={{ transform: `translateY(${top}px)` }}
      onClick={() => onSelect(node)}
      onDoubleClick={() => isDir && onToggle(node)}
    >
      {guides}
      <span
        className={`tree-chevron${isDir ? ' dir' : ''}${node.dir?.open ? ' open' : ''}`}
        onClick={(e) => {
          if (!isDir) return;
          e.stopPropagation();
          onToggle(node);
        }}
      >
        {isDir ? '›' : ''}
      </span>
      <span className={`tree-status s-${cls ?? 'none'}`}>{node.status || ''}</span>
      <span className="tree-name">
        {node.name}
        {isDir && <span className="tree-slash">/</span>}
      </span>
      {isDir && <span className="tree-count">{childrenOf(node).length}</span>}
      <span className="tree-size">{node.status ? formatSize(node.size) : ''}</span>
    </div>
  );
});

export function TreeView({
  filter, selected, onSelect,
}: {
  filter: Filter;
  selected: TNode | null;
  onSelect: (n: TNode | null) => void;
}) {
  const scroller = useRef<HTMLDivElement>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const [height, setHeight] = useState(600);
  const version = useSyncExternalStore(store.subscribe, () => store.treeVersion);

  useLayoutEffect(() => {
    const el = scroller.current;
    if (!el) return;
    setHeight(el.clientHeight);
    const ro = new ResizeObserver(() => setHeight(el.clientHeight));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  // eslint-disable-next-line react-hooks/exhaustive-deps
  const rows = useMemo(() => store.visibleRows(filter), [version, filter]);

  const onToggle = useCallback((n: TNode) => store.setOpen(n, !n.dir?.open), []);

  const scrollToIndex = (i: number) => {
    const el = scroller.current;
    if (!el) return;
    const top = i * ROW_HEIGHT;
    if (top < el.scrollTop) el.scrollTop = top;
    else if (top + ROW_HEIGHT > el.scrollTop + el.clientHeight) {
      el.scrollTop = top + ROW_HEIGHT - el.clientHeight;
    }
  };

  const onKeyDown = (e: React.KeyboardEvent) => {
    if (!rows.length) return;
    const i = selected ? rows.indexOf(selected) : -1;
    const page = Math.max(1, Math.floor(height / ROW_HEIGHT) - 1);
    let next = i;
    switch (e.key) {
      case 'ArrowDown': next = Math.min(rows.length - 1, i + 1); break;
      case 'ArrowUp': next = Math.max(0, i - 1); break;
      case 'PageDown': next = Math.min(rows.length - 1, i + page); break;
      case 'PageUp': next = Math.max(0, i - page); break;
      case 'Home': next = 0; break;
      case 'End': next = rows.length - 1; break;
      case 'ArrowRight':
        if (selected?.dir) {
          if (!selected.dir.open) store.setOpen(selected, true);
          else next = Math.min(rows.length - 1, i + 1);
        }
        break;
      case 'ArrowLeft':
        if (selected) {
          if (selected.dir?.open) store.setOpen(selected, false);
          else if (selected.parent && selected.parent.parent) next = rows.indexOf(selected.parent);
        }
        break;
      default:
        return;
    }
    e.preventDefault();
    if (next !== i && next >= 0) {
      onSelect(rows[next]);
      scrollToIndex(next);
    }
  };

  const first = Math.max(0, Math.floor(scrollTop / ROW_HEIGHT) - OVERSCAN);
  const last = Math.min(rows.length, Math.ceil((scrollTop + height) / ROW_HEIGHT) + OVERSCAN);
  const slice = [];
  for (let i = first; i < last; i++) {
    const n = rows[i];
    slice.push(
      <Row
        key={nodePath(n)}
        node={n}
        top={i * ROW_HEIGHT}
        selected={n === selected}
        onSelect={onSelect}
        onToggle={onToggle}
        version={version}
      />,
    );
  }

  return (
    <div
      className="tree-scroller"
      ref={scroller}
      tabIndex={0}
      onKeyDown={onKeyDown}
      onScroll={(e) => setScrollTop(e.currentTarget.scrollTop)}
    >
      <div className="tree-canvas" style={{ height: rows.length * ROW_HEIGHT }}>
        {slice}
      </div>
    </div>
  );
}
