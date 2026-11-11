// Scan state lives here, outside React. The engine can report tens of
// thousands of hits a second; putting each one through setState would rebuild
// the whole tree every time. Instead hits mutate this store and subscribers
// are told at most a few times a second.

export interface TNode {
  name: string;
  path: string; // "/admin/login", "" for the root
  parent: TNode | null;
  depth: number;
  status: number; // 0 = only seen as a parent directory, never answered itself
  size: number;
  hit: boolean;
  open: boolean;
  children: TNode[];
  index: Map<string, TNode> | null; // children by name, created on first child
  sorted: boolean;
}

export type RunState = 'idle' | 'running' | 'done' | 'stopped' | 'failed';

export interface Stats {
  state: RunState;
  done: number;
  total: number;
  hits: number;
  dropped: number;
  startedAt: number;
  finishedAt: number;
  rps: number;
}

export type StatusClass = '2xx' | '3xx' | '4xx' | '5xx';
export const STATUS_CLASSES: StatusClass[] = ['2xx', '3xx', '4xx', '5xx'];

export function statusClass(status: number): StatusClass | null {
  if (status >= 200 && status < 300) return '2xx';
  if (status >= 300 && status < 400) return '3xx';
  if (status >= 400 && status < 500) return '4xx';
  if (status >= 500 && status < 600) return '5xx';
  return null;
}

export function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

// One line of the engine's live output (ffig_core -l).
type EngineEvent =
  | { t: 'hit'; path: string; status: number; size: number }
  | { t: 'prog' | 'done'; done: number; total: number; hits: number; dropped: number }
  | { t: 'log'; msg: string };

export interface Filter {
  text: string;
  hidden: Set<StatusClass>;
}

const MAX_LOG_LINES = 500;

function makeNode(name: string, parent: TNode | null): TNode {
  return {
    name,
    path: parent ? `${parent.path}/${name}` : '',
    parent,
    depth: parent ? parent.depth + 1 : 0,
    status: 0,
    size: 0,
    hit: false,
    open: true,
    children: [],
    index: null,
    sorted: true,
  };
}

// Directories first, then by name.
function compareNodes(a: TNode, b: TNode): number {
  const ad = a.children.length > 0 ? 0 : 1;
  const bd = b.children.length > 0 ? 0 : 1;
  if (ad !== bd) return ad - bd;
  return a.name < b.name ? -1 : a.name > b.name ? 1 : 0;
}

export class ScanStore {
  root: TNode = makeNode('', null);
  nodeCount = 0;
  classCounts: Record<StatusClass, number> = { '2xx': 0, '3xx': 0, '4xx': 0, '5xx': 0 };
  logs: string[] = [];
  stats: Stats = {
    state: 'idle', done: 0, total: 0, hits: 0, dropped: 0, startedAt: 0, finishedAt: 0, rps: 0,
  };

  // Bumped when the tree changes shape or content; views compare against it.
  treeVersion = 0;
  // Bumped on every notification, as the snapshot for useSyncExternalStore.
  version = 0;

  private listeners = new Set<() => void>();
  private timer: ReturnType<typeof setTimeout> | null = null;
  private lastProg = { at: 0, done: 0 };

  subscribe = (fn: () => void) => {
    this.listeners.add(fn);
    return () => {
      this.listeners.delete(fn);
    };
  };

  // Coalesces notifications. Large trees get a longer interval because every
  // notification makes the view walk the open part of the tree again.
  private schedule() {
    if (this.timer !== null) return;
    const delay = Math.min(500, 60 + this.nodeCount / 500);
    this.timer = setTimeout(() => {
      this.timer = null;
      this.emit();
    }, delay);
  }

  private emit() {
    this.version++;
    this.listeners.forEach((fn) => fn());
  }

  reset() {
    this.root = makeNode('', null);
    this.nodeCount = 0;
    this.classCounts = { '2xx': 0, '3xx': 0, '4xx': 0, '5xx': 0 };
    this.logs = [];
    this.stats = {
      state: 'idle', done: 0, total: 0, hits: 0, dropped: 0, startedAt: 0, finishedAt: 0, rps: 0,
    };
    this.treeVersion++;
    this.emit();
  }

  begin() {
    this.reset();
    this.stats.state = 'running';
    this.stats.startedAt = performance.now();
    this.lastProg = { at: this.stats.startedAt, done: 0 };
    this.emit();
  }

  finish(state: RunState) {
    if (this.stats.state !== 'running') return;
    this.stats.state = state;
    this.stats.finishedAt = performance.now();
    const secs = (this.stats.finishedAt - this.stats.startedAt) / 1000;
    this.stats.rps = secs > 0 ? this.stats.done / secs : 0;
    this.emit();
  }

  log(line: string) {
    this.logs.push(line);
    if (this.logs.length > MAX_LOG_LINES) this.logs.splice(0, this.logs.length - MAX_LOG_LINES);
    this.schedule();
  }

  // One chunk of the engine's output: newline-separated JSON events.
  ingest(chunk: string) {
    let start = 0;
    while (start < chunk.length) {
      let end = chunk.indexOf('\n', start);
      if (end === -1) end = chunk.length;
      if (end > start) this.ingestLine(chunk.slice(start, end));
      start = end + 1;
    }
    this.schedule();
  }

  private ingestLine(line: string) {
    if (line.charCodeAt(0) !== 123 /* { */) {
      this.log(line);
      return;
    }
    let ev: EngineEvent;
    try {
      ev = JSON.parse(line);
    } catch {
      this.log(line);
      return;
    }
    switch (ev.t) {
      case 'hit':
        this.insert(ev.path, ev.status, ev.size);
        break;
      case 'prog':
      case 'done': {
        const now = performance.now();
        const dt = (now - this.lastProg.at) / 1000;
        if (dt >= 0.45) {
          const inst = (ev.done - this.lastProg.done) / dt;
          // Light smoothing so the number is readable.
          this.stats.rps = this.stats.rps === 0 ? inst : this.stats.rps * 0.5 + inst * 0.5;
          this.lastProg = { at: now, done: ev.done };
        }
        this.stats.done = ev.done;
        this.stats.total = ev.total;
        this.stats.hits = ev.hits;
        this.stats.dropped = ev.dropped;
        break;
      }
      case 'log':
        this.log(ev.msg);
        break;
    }
  }

  insert(path: string, status: number, size: number) {
    let node = this.root;
    let start = 0;
    const len = path.length;
    while (start < len) {
      let end = path.indexOf('/', start);
      if (end === -1) end = len;
      if (end > start) {
        const name = path.slice(start, end);
        let child = node.index?.get(name);
        if (!child) {
          child = makeNode(name, node);
          if (!node.index) node.index = new Map();
          node.index.set(name, child);
          node.children.push(child);
          node.sorted = false;
          // A file that just became a directory changes its sort position.
          if (node.children.length === 1 && node.parent) node.parent.sorted = false;
          this.nodeCount++;
        }
        node = child;
      }
      start = end + 1;
    }
    if (node.hit) {
      const old = statusClass(node.status);
      if (old) this.classCounts[old]--;
    }
    node.hit = true;
    node.status = status;
    node.size = size;
    const cls = statusClass(status);
    if (cls) this.classCounts[cls]++;
    this.treeVersion++;
  }

  setOpen(node: TNode, open: boolean) {
    if (node.open === open) return;
    node.open = open;
    this.treeVersion++;
    this.emit();
  }

  setAllOpen(open: boolean) {
    const stack: TNode[] = [...this.root.children];
    while (stack.length) {
      const n = stack.pop()!;
      if (n.children.length) {
        n.open = open;
        for (const c of n.children) stack.push(c);
      }
    }
    this.treeVersion++;
    this.emit();
  }

  private sortChildren(node: TNode) {
    if (!node.sorted) {
      node.children.sort(compareNodes);
      node.sorted = true;
    }
  }

  // The rows the tree view should show, top to bottom. Only open branches are
  // walked, so the cost follows what is on display, not the size of the scan.
  // With a filter the whole tree has to be checked once to find which
  // branches contain a match.
  visibleRows(filter: Filter): TNode[] {
    const text = filter.text.trim().toLowerCase();
    const filtering = text.length > 0 || filter.hidden.size > 0;
    let keep: Set<TNode> | null = null;

    if (filtering) {
      keep = new Set();
      // Post-order without recursion: a node is kept if it matches or any
      // descendant does.
      const order: TNode[] = [];
      const stack: TNode[] = [...this.root.children];
      while (stack.length) {
        const n = stack.pop()!;
        order.push(n);
        for (const c of n.children) stack.push(c);
      }
      for (let i = order.length - 1; i >= 0; i--) {
        const n = order[i];
        if (keep.has(n)) {
          if (n.parent) keep.add(n.parent);
          continue;
        }
        if (!n.hit) continue;
        const cls = statusClass(n.status);
        if (cls && filter.hidden.has(cls)) continue;
        if (text && !n.path.toLowerCase().includes(text)) continue;
        keep.add(n);
        if (n.parent) keep.add(n.parent);
      }
    }

    const rows: TNode[] = [];
    const stack: TNode[] = [];
    const pushChildren = (n: TNode) => {
      this.sortChildren(n);
      for (let i = n.children.length - 1; i >= 0; i--) {
        const c = n.children[i];
        if (!keep || keep.has(c)) stack.push(c);
      }
    };
    pushChildren(this.root);
    while (stack.length) {
      const n = stack.pop()!;
      rows.push(n);
      // A text search shows its matches even inside collapsed folders.
      if (n.children.length && (n.open || (keep !== null && text.length > 0))) pushChildren(n);
    }
    return rows;
  }

  // Every node in display order, ignoring collapse state. Used by exports.
  allNodes(): TNode[] {
    const out: TNode[] = [];
    const stack: TNode[] = [];
    const pushChildren = (n: TNode) => {
      this.sortChildren(n);
      for (let i = n.children.length - 1; i >= 0; i--) stack.push(n.children[i]);
    };
    pushChildren(this.root);
    while (stack.length) {
      const n = stack.pop()!;
      out.push(n);
      if (n.children.length) pushChildren(n);
    }
    return out;
  }
}

export const store = new ScanStore();
