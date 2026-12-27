// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Yazdan Samari
import { store, childrenOf, nodePath, type TNode } from './store';

export const EXPORT_FORMATS = ['JSON', 'CSV', 'TEXT', 'XML', 'HTML', 'ZIP', 'PNG', 'JPEG', 'PDF'] as const;
export type ExportFormat = (typeof EXPORT_FORMATS)[number];

export function exportExtension(format: ExportFormat): string {
  if (format === 'JPEG') return 'jpg';
  if (format === 'TEXT') return 'txt';
  return format.toLowerCase();
}

// Paths and sizes come from the target, so everything written into a
// structured file is escaped for that format.
const xmlEscape = (s: string) =>
  s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]!));

function csvField(s: string): string {
  // A leading = + - @ would be run as a formula by spreadsheet programs.
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

interface JsonNode {
  name: string;
  is_hit: boolean;
  status: number;
  size: number;
  children: JsonNode[];
}

// Same shape as the engine's own JSON output.
function toJson(): JsonNode {
  const convert = (n: TNode): JsonNode => ({
    name: n.parent ? n.name : 'root',
    is_hit: n.status !== 0,
    status: n.status,
    size: n.size,
    children: [],
  });
  const rootOut = convert(store.root);
  const stack: [TNode, JsonNode][] = [[store.root, rootOut]];
  while (stack.length) {
    const [src, dst] = stack.pop()!;
    for (const c of childrenOf(src)) {
      const out = convert(c);
      dst.children.push(out);
      if (c.dir) stack.push([c, out]);
    }
  }
  return rootOut;
}

function toCsv(nodes: TNode[]): string {
  const lines = ['Path,Status,Size'];
  for (const n of nodes) if (n.status) lines.push(`${csvField(nodePath(n))},${n.status},${n.size}`);
  return lines.join('\n');
}

// The tree as indented text, one node per line, the way `tree` prints it.
export function toTextLines(nodes: TNode[]): string[] {
  const lines = ['/'];
  for (const n of nodes) {
    let prefix = '';
    for (let p = n.parent; p && p.parent; p = p.parent) {
      const siblings = childrenOf(p.parent);
      prefix = (siblings[siblings.length - 1] === p ? '    ' : '│   ') + prefix;
    }
    const siblings = childrenOf(n.parent!);
    const branch = siblings[siblings.length - 1] === n ? '└── ' : '├── ';
    const label = n.status ? `[${n.status}] ${n.name}  (${n.size} bytes)` : `${n.name}/`;
    lines.push(prefix + branch + label);
  }
  return lines;
}

function toXml(nodes: TNode[]): string {
  const lines = ['<?xml version="1.0" encoding="UTF-8"?>', '<tree>'];
  for (const n of nodes) {
    if (n.status) lines.push(`  <node path="${xmlEscape(nodePath(n))}" status="${n.status}" size="${n.size}" />`);
  }
  lines.push('</tree>');
  return lines.join('\n');
}

function toHtml(nodes: TNode[]): string {
  const rows = nodes
    .filter((n) => n.status)
    .map((n) => `<tr><td>${n.status}</td><td>${xmlEscape(nodePath(n))}</td><td>${n.size}</td></tr>`);
  return [
    '<!DOCTYPE html><html><head><meta charset="utf-8"><title>FFIG results</title>',
    '<style>body{font-family:sans-serif}table{border-collapse:collapse}td,th{padding:2px 12px;text-align:left;font-family:monospace}</style>',
    '</head><body><h1>FFIG results</h1><table><tr><th>Status</th><th>Path</th><th>Size</th></tr>',
    ...rows,
    '</table></body></html>',
  ].join('\n');
}

// Images are drawn straight onto a canvas from the text form. A canvas has a
// maximum height, so very long trees are cut off with a note.
const IMAGE_MAX_LINES = 1500;

async function toImage(lines: string[], type: 'image/png' | 'image/jpeg', bg: string, fg: string): Promise<Uint8Array> {
  const total = lines.length;
  if (total > IMAGE_MAX_LINES) {
    lines = lines.slice(0, IMAGE_MAX_LINES);
    lines.push(`… ${total - IMAGE_MAX_LINES} more lines not shown. Use a text format for the full tree.`);
  }
  const lineHeight = 18;
  const pad = 16;
  const font = '13px ui-monospace, "DejaVu Sans Mono", monospace';
  const canvas = document.createElement('canvas');
  const ctx = canvas.getContext('2d')!;
  ctx.font = font;
  let width = 0;
  for (const l of lines) width = Math.max(width, ctx.measureText(l).width);
  canvas.width = Math.min(8000, Math.ceil(width) + pad * 2);
  canvas.height = lines.length * lineHeight + pad * 2;
  ctx.fillStyle = bg;
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.font = font;
  ctx.fillStyle = fg;
  ctx.textBaseline = 'top';
  lines.forEach((l, i) => ctx.fillText(l, pad, pad + i * lineHeight));
  const blob: Blob = await new Promise((resolve, reject) =>
    canvas.toBlob((b) => (b ? resolve(b) : reject(new Error('Could not encode the image'))), type, 0.92));
  return new Uint8Array(await blob.arrayBuffer());
}

const PDF_MAX_LINES = 20000;

async function toPdf(nodes: TNode[]): Promise<Uint8Array> {
  const { jsPDF } = await import('jspdf');
  // The built-in PDF fonts have no box-drawing characters, so the PDF is a
  // plain indented list.
  let lines = nodes.map((n) => {
    const indent = '  '.repeat(n.depth - 1);
    return n.status ? `${indent}[${n.status}] ${n.name}  (${n.size} bytes)` : `${indent}${n.name}/`;
  });
  if (lines.length > PDF_MAX_LINES) {
    const more = lines.length - PDF_MAX_LINES;
    lines = lines.slice(0, PDF_MAX_LINES);
    lines.push(`... ${more} more lines not shown. Use a text format for the full tree.`);
  }
  const pdf = new jsPDF('p', 'mm', 'a4');
  pdf.setFont('courier', 'normal');
  pdf.setFontSize(8);
  const lineHeight = 3.6;
  const top = 14;
  const bottom = pdf.internal.pageSize.getHeight() - 12;
  let y = top;
  for (const l of lines) {
    if (y > bottom) {
      pdf.addPage();
      y = top;
    }
    pdf.text(l.replace(/[^\x20-\x7e]/g, '?'), 12, y);
    y += lineHeight;
  }
  return new Uint8Array(pdf.output('arraybuffer'));
}

export async function buildExport(
  format: ExportFormat,
  colors: { bg: string; fg: string },
): Promise<string | Uint8Array> {
  const nodes = store.allNodes();
  switch (format) {
    case 'JSON': return JSON.stringify(toJson(), null, 2);
    case 'CSV': return toCsv(nodes);
    case 'TEXT': return toTextLines(nodes).join('\n');
    case 'XML': return toXml(nodes);
    case 'HTML': return toHtml(nodes);
    case 'ZIP': {
      const { default: JSZip } = await import('jszip');
      const zip = new JSZip();
      zip.file('ffig_tree.json', JSON.stringify(toJson(), null, 2));
      zip.file('ffig_tree.csv', toCsv(nodes));
      zip.file('ffig_tree.txt', toTextLines(nodes).join('\n'));
      return zip.generateAsync({ type: 'uint8array' });
    }
    case 'PNG': return toImage(toTextLines(nodes), 'image/png', colors.bg, colors.fg);
    case 'JPEG': return toImage(toTextLines(nodes), 'image/jpeg', colors.bg, colors.fg);
    case 'PDF': return toPdf(nodes);
  }
}
