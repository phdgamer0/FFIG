import { useCallback, useEffect, useMemo, useRef, useState, useSyncExternalStore } from 'react';
import type { CSSProperties, ReactNode } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import { open as openDialog, save as saveDialog } from '@tauri-apps/plugin-dialog';
import { open as openBrowser } from '@tauri-apps/plugin-shell';
import { writeTextFile, writeFile } from '@tauri-apps/plugin-fs';
import { getCurrentWindow } from '@tauri-apps/api/window';
import { getCurrentWebview } from '@tauri-apps/api/webview';

import { THEMES } from './theme';
import { Menu, type MenuItem } from './ddmenu';
import { TreeView } from './TreeView';
import { store, statusClass, formatSize, STATUS_CLASSES, type Filter, type StatusClass, type TNode } from './store';
import { buildExport, exportExtension, EXPORT_FORMATS, type ExportFormat } from './exporters';

const REPO_URL = 'https://github.com/phdgamer0/FFIG';

// ---------------------------------------------------------------- settings

interface Wordlist {
  path: string;
  name: string;
  keyword: string;
}

type Protocol = 'h1' | 'pipeline' | 'h2';

interface Settings {
  url: string;
  method: string;
  mode: string;
  wordlists: Wordlist[];
  headers: string; // one per line
  data: string;
  connections: string;
  timeout: string;
  protocol: Protocol;
  depth: string;
  followRedirects: boolean;
  proxy: string;
  mutator: string;
  autoFilter: boolean;
  matchCodes: string;
  filterCodes: string;
  matchSizes: string;
  filterSizes: string;
  recursion: boolean;
  recursionDepth: string;
}

const DEFAULTS: Settings = {
  url: '', method: 'GET', mode: 'clusterbomb', wordlists: [], headers: '', data: '',
  connections: '', timeout: '', protocol: 'h1', depth: '', followRedirects: false, proxy: '',
  mutator: '', autoFilter: true, matchCodes: '', filterCodes: '', matchSizes: '', filterSizes: '',
  recursion: false, recursionDepth: '',
};

function loadJson<T>(key: string, fallback: T): T {
  try {
    const raw = localStorage.getItem(key);
    return raw ? { ...fallback, ...JSON.parse(raw) } : fallback;
  } catch {
    return fallback;
  }
}

function saveJson(key: string, value: unknown) {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch {
    // Storage can be unavailable; settings then just don't persist.
  }
}

function headerLines(s: Settings): string[] {
  return s.headers.split('\n').map((h) => h.trim()).filter(Boolean);
}

function buildArgs(s: Settings): string[] {
  const args = ['-u', s.url.trim()];
  for (const w of s.wordlists) args.push('-w', `${w.path}:${w.keyword}`);
  args.push('-m', s.mode, '-X', s.method);
  for (const h of headerLines(s)) args.push('-H', h);
  if (s.data) args.push('-d', s.data);
  if (s.connections) args.push('-t', s.connections);
  if (s.timeout) args.push('-T', s.timeout);
  if (s.protocol === 'h2') args.push('-2');
  if (s.protocol === 'pipeline') args.push('-p', s.depth || '16');
  else if (s.protocol === 'h2' && s.depth) args.push('-p', s.depth);
  if (s.followRedirects) args.push('-r');
  if (s.proxy.trim()) args.push('-x', s.proxy.trim());
  if (s.mutator.trim()) args.push('-M', s.mutator.trim());
  if (!s.autoFilter) args.push('-A');
  if (s.matchCodes.trim()) args.push('-c', s.matchCodes.trim());
  if (s.filterCodes.trim()) args.push('-f', s.filterCodes.trim());
  if (s.matchSizes.trim()) args.push('-S', s.matchSizes.trim());
  if (s.filterSizes.trim()) args.push('-F', s.filterSizes.trim());
  if (s.recursion) {
    args.push('-R');
    if (s.recursionDepth) args.push('-D', s.recursionDepth);
  }
  args.push('-l');
  return args;
}

const shellQuote = (a: string) => (/^[\w@%+=:,./-]+$/.test(a) ? a : `'${a.replace(/'/g, `'\\''`)}'`);

// Things that would make the engine refuse to start or scan nothing.
function problems(s: Settings): string[] {
  const out: string[] = [];
  if (!s.url.trim()) out.push('Enter a target URL.');
  else if (!/^https?:\/\//i.test(s.url.trim())) out.push('The URL has to start with http:// or https://.');
  if (s.wordlists.length === 0) out.push('Add at least one wordlist.');
  const keywords = s.wordlists.map((w) => w.keyword);
  if (keywords.some((k) => !k)) out.push('Every wordlist needs a keyword.');
  if (new Set(keywords).size !== keywords.length) out.push('Two wordlists share a keyword.');
  const haystack = `${s.url}\n${s.headers}\n${s.data}`;
  const unused = keywords.filter((k) => k && !haystack.includes(k));
  if (unused.length) out.push(`${unused.join(', ')} does not appear in the URL, headers or data.`);
  return out;
}

// Things that will run but may not do what the user expects.
function cautions(s: Settings): string[] {
  const out: string[] = [];
  if (s.protocol === 'pipeline' && s.method !== 'GET' && s.method !== 'HEAD') {
    out.push(`Pipelining re-sends unanswered requests, so a ${s.method} can reach the server twice.`);
  }
  if (s.protocol === 'h2' && s.proxy.trim()) out.push('HTTP/2 is not supported through a proxy; HTTP/1.1 will be used.');
  return out;
}

function nextKeyword(taken: string[]): string {
  if (!taken.includes('FUZZ')) return 'FUZZ';
  for (let i = 2; ; i++) if (!taken.includes(`FUZ${i}`)) return `FUZ${i}`;
}

// ------------------------------------------------------------ small pieces

function useStoreVersion() {
  return useSyncExternalStore(store.subscribe, () => store.version);
}

function Section({ title, open, onToggle, children }: {
  title: string; open: boolean; onToggle: () => void; children: ReactNode;
}) {
  return (
    <div className={`section${open ? ' open' : ''}`}>
      <button className="section-head" onClick={onToggle}>
        <span className="section-chevron">›</span>
        {title}
      </button>
      {open && <div className="section-body">{children}</div>}
    </div>
  );
}

function Field({ label, flag, hint, children }: {
  label: string; flag?: string; hint?: string; children: ReactNode;
}) {
  return (
    <label className="field">
      <span className="field-label">
        {label}
        {flag && <code>{flag}</code>}
      </span>
      {children}
      {hint && <span className="field-hint">{hint}</span>}
    </label>
  );
}

function Check({ label, flag, checked, onChange }: {
  label: string; flag?: string; checked: boolean; onChange: (v: boolean) => void;
}) {
  return (
    <label className="check">
      <input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} />
      <span>{label}</span>
      {flag && <code>{flag}</code>}
    </label>
  );
}

function formatElapsed(ms: number): string {
  const total = Math.max(0, ms) / 1000;
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  const mm = String(m).padStart(2, '0');
  const ss = s.toFixed(1).padStart(4, '0');
  return h > 0 ? `${h}:${mm}:${ss}` : `${mm}:${ss}`;
}

const STATE_LABEL = { idle: 'Ready', running: 'Scanning', done: 'Finished', stopped: 'Stopped', failed: 'Failed' };

function StatusBar() {
  useStoreVersion();
  const { state, done, total, hits, dropped, startedAt, finishedAt, rps } = store.stats;
  const [now, setNow] = useState(0);

  // The clock is the only thing that moves between engine updates, and it
  // re-renders this bar alone.
  useEffect(() => {
    if (state !== 'running') return;
    const id = setInterval(() => setNow(performance.now()), 100);
    return () => clearInterval(id);
  }, [state]);

  const elapsed = state === 'idle' ? 0 : (state === 'running' ? Math.max(now, startedAt) : finishedAt) - startedAt;
  const fraction = total > 0 ? Math.min(1, done / total) : 0;
  const eta = state === 'running' && rps > 0 && total > done ? formatElapsed(((total - done) / rps) * 1000) : null;

  return (
    <footer className="statusbar">
      <span className={`state state-${state}`}>{STATE_LABEL[state]}</span>
      <span className="stat"><b>{Math.round(rps).toLocaleString()}</b> req/s</span>
      <div className="progress">
        <div className="progress-track">
          <div className="progress-fill" style={{ width: `${fraction * 100}%` }} />
        </div>
        <span className="stat">
          {done.toLocaleString()} / {total.toLocaleString()}
          {total > 0 && ` (${Math.floor(fraction * 100)}%)`}
        </span>
      </div>
      <span className="stat"><b>{hits.toLocaleString()}</b> hits</span>
      {dropped > 0 && (
        <span className="stat warn" title="Requests abandoned after four failed attempts. The results may be incomplete.">
          <b>{dropped.toLocaleString()}</b> failed
        </span>
      )}
      <span className="stat">{formatElapsed(elapsed)}{eta && ` · ${eta} left`}</span>
    </footer>
  );
}

function LogView() {
  const version = useStoreVersion();
  const end = useRef<HTMLDivElement>(null);
  useEffect(() => end.current?.scrollIntoView(), [version]);
  return (
    <div className="log">
      {store.logs.length === 0 && <div className="empty">Nothing logged yet.</div>}
      {store.logs.map((l, i) => <div key={i} className="log-line">{l}</div>)}
      <div ref={end} />
    </div>
  );
}

function Inspector({ node, baseUrl, onNotice }: {
  node: TNode | null; baseUrl: string; onNotice: (text: string) => void;
}) {
  useStoreVersion();
  if (!node) return <div className="empty">Select a result to see its details.</div>;

  let origin = '';
  try {
    origin = new URL(baseUrl.trim()).origin;
  } catch {
    // No usable URL yet; the buttons below are disabled.
  }
  const fullUrl = origin ? origin + node.path : '';
  const cls = statusClass(node.status);
  const copy = async (text: string) => {
    await navigator.clipboard.writeText(text);
    onNotice('Copied.');
  };

  return (
    <div className="inspector">
      <div className="inspector-path">{node.path}</div>
      <dl>
        <dt>Status</dt>
        <dd className={`s-${cls ?? 'none'}`}>
          {node.hit ? node.status : 'Not requested directly'}
        </dd>
        {node.hit && (<><dt>Size</dt><dd>{formatSize(node.size)} <span className="dim">({node.size.toLocaleString()} bytes)</span></dd></>)}
        {node.children.length > 0 && (<><dt>Contains</dt><dd>{node.children.length.toLocaleString()} entries</dd></>)}
        {fullUrl && (<><dt>URL</dt><dd className="selectable">{fullUrl}</dd></>)}
      </dl>
      <button className="btn" disabled={!fullUrl} onClick={() => openBrowser(fullUrl).catch((e) => onNotice(String(e)))}>
        Open in browser
      </button>
      <button className="btn" disabled={!fullUrl} onClick={() => copy(fullUrl)}>Copy URL</button>
      <button className="btn" onClick={() => copy(node.path)}>Copy path</button>
    </div>
  );
}

// ---------------------------------------------------------------- the app

export default function App() {
  const [themeKey, setThemeKey] = useState(() => localStorage.getItem('ffig.theme') || 'AiSlop');
  const theme = THEMES[themeKey] || THEMES.AiSlop;
  const [cfg, setCfg] = useState<Settings>(() => loadJson('ffig.settings', DEFAULTS));
  const [open, setOpen] = useState<Record<string, boolean>>(() =>
    loadJson('ffig.sections', { target: true, speed: true }));
  const [widths, setWidths] = useState(() => loadJson('ffig.widths', { left: 320, right: 280 }));
  const [tab, setTab] = useState<'results' | 'log'>('results');
  const [selected, setSelected] = useState<TNode | null>(null);
  const [search, setSearch] = useState('');
  const [hidden, setHidden] = useState<Set<StatusClass>>(new Set());
  const [notice, setNotice] = useState<{ kind: 'error' | 'info'; text: string } | null>(null);
  const [modal, setModal] = useState<'about' | 'keys' | null>(null);
  const stopped = useRef(false);
  const [zoom, setZoom] = useState(() => Number(localStorage.getItem('ffig.zoom')) || 1);

  useEffect(() => {
    localStorage.setItem('ffig.zoom', String(zoom));
    getCurrentWebview().setZoom(zoom).catch(() => {});
  }, [zoom]);
  const zoomBy = useCallback((step: number) =>
    setZoom((z) => (step === 0 ? 1 : Math.min(2.5, Math.max(0.5, Math.round((z + step) * 10) / 10)))), []);

  useStoreVersion();
  const running = store.stats.state === 'running';

  useEffect(() => saveJson('ffig.settings', cfg), [cfg]);
  useEffect(() => saveJson('ffig.sections', open), [open]);
  useEffect(() => saveJson('ffig.widths', widths), [widths]);
  useEffect(() => localStorage.setItem('ffig.theme', themeKey), [themeKey]);

  useEffect(() => {
    if (!notice || notice.kind === 'error') return;
    const id = setTimeout(() => setNotice(null), 2500);
    return () => clearTimeout(id);
  }, [notice]);

  const set = <K extends keyof Settings>(key: K, value: Settings[K]) => setCfg((c) => ({ ...c, [key]: value }));
  const toggleSection = (k: string) => setOpen((o) => ({ ...o, [k]: !o[k] }));
  const filter: Filter = useMemo(() => ({ text: search, hidden }), [search, hidden]);

  // One listener for the whole life of the window.
  useEffect(() => {
    const un = listen<string>('fuzzer-batch', (e) => store.ingest(e.payload));
    return () => {
      un.then((f) => f());
    };
  }, []);

  const start = useCallback(async (s: Settings) => {
    if (store.stats.state === 'running') return;
    const errors = problems(s);
    if (errors.length) {
      setNotice({ kind: 'error', text: errors.join(' ') });
      return;
    }
    setNotice(null);
    setSelected(null);
    setTab('results');
    stopped.current = false;
    const args = buildArgs(s);
    store.begin();
    store.log(`$ ffig_core ${args.map(shellQuote).join(' ')}`);
    try {
      const code = await invoke<number>('run_fuzzer', { args });
      if (stopped.current) store.finish('stopped');
      else if (code === 0) store.finish('done');
      else {
        store.finish('failed');
        setNotice({ kind: 'error', text: 'The engine exited with an error. The Log tab has the details.' });
      }
    } catch (e) {
      store.log(String(e));
      store.finish('failed');
      setNotice({ kind: 'error', text: String(e) });
    }
  }, []);

  const stop = useCallback(() => {
    stopped.current = true;
    invoke('stop_fuzzer');
  }, []);

  // Test hook, see autorun_config in src-tauri/src/lib.rs.
  useEffect(() => {
    invoke<string | null>('autorun_config').then(async (raw) => {
      if (!raw) return;
      const a = JSON.parse(raw);
      const s: Settings = {
        ...DEFAULTS, ...a.settings,
        url: a.url,
        wordlists: [{ path: a.wordlist, name: 'autorun', keyword: 'FUZZ' }],
        matchCodes: a.codes || '',
        autoFilter: false,
      };
      setCfg(s);
      await start(s);
      requestAnimationFrame(() => requestAnimationFrame(() => invoke('autorun_report', { msg: 'ui-done' })));
    }).catch(() => {});
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const toggleFullscreen = async () => {
    const w = getCurrentWindow();
    await w.setFullscreen(!(await w.isFullscreen()));
  };

  const cfgRef = useRef(cfg);
  useEffect(() => {
    cfgRef.current = cfg;
  }, [cfg]);
  const focusSearch = useCallback(() => {
    setTab('results');
    requestAnimationFrame(() => document.querySelector<HTMLInputElement>('.search')?.focus());
  }, []);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'F11') {
        e.preventDefault();
        toggleFullscreen();
      } else if (e.ctrlKey && e.key === 'Enter') {
        e.preventDefault();
        start(cfgRef.current);
      } else if (e.ctrlKey && e.key.toLowerCase() === 'f') {
        e.preventDefault();
        focusSearch();
      } else if (e.ctrlKey && (e.key === '+' || e.key === '=')) {
        e.preventDefault();
        zoomBy(0.1);
      } else if (e.ctrlKey && (e.key === '-' || e.key === '_')) {
        e.preventDefault();
        zoomBy(-0.1);
      } else if (e.ctrlKey && e.key === '0') {
        e.preventDefault();
        zoomBy(0);
      } else if (e.key === 'Escape') {
        setModal(null);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [start, focusSearch, zoomBy]);

  const addWordlists = async () => {
    try {
      const picked = await openDialog({
        multiple: true,
        title: 'Select wordlists',
        filters: [{ name: 'Wordlists', extensions: ['txt', 'csv', 'list', 'lst'] }, { name: 'All files', extensions: ['*'] }],
      });
      if (!picked) return;
      const paths = Array.isArray(picked) ? picked : [picked];
      setCfg((c) => {
        const wordlists = [...c.wordlists];
        for (const path of paths) {
          if (wordlists.some((w) => w.path === path)) continue;
          wordlists.push({
            path,
            name: path.split(/[/\\]/).pop() || path,
            keyword: nextKeyword(wordlists.map((w) => w.keyword)),
          });
        }
        return { ...c, wordlists };
      });
      setOpen((o) => ({ ...o, target: true }));
    } catch (e) {
      setNotice({ kind: 'error', text: `Could not open the file dialog: ${e}` });
    }
  };

  const updateWordlist = (i: number, keyword: string) =>
    setCfg((c) => ({ ...c, wordlists: c.wordlists.map((w, j) => (j === i ? { ...w, keyword } : w)) }));
  const removeWordlist = (i: number) =>
    setCfg((c) => ({ ...c, wordlists: c.wordlists.filter((_, j) => j !== i) }));

  const doExport = async (format: ExportFormat) => {
    if (store.nodeCount === 0) {
      setNotice({ kind: 'error', text: 'There are no results to export yet.' });
      return;
    }
    try {
      const ext = exportExtension(format);
      const path = await saveDialog({
        title: `Export results as ${format}`,
        defaultPath: `ffig_results.${ext}`,
        filters: [{ name: format, extensions: [ext] }],
      });
      if (!path) return;
      const out = await buildExport(format, { bg: theme.MasterBgColor, fg: theme.MasterTextColor });
      if (typeof out === 'string') await writeTextFile(path, out);
      else await writeFile(path, out);
      setNotice({ kind: 'info', text: `Exported to ${path}` });
    } catch (e) {
      setNotice({ kind: 'error', text: `Export failed: ${e}` });
    }
  };

  const clearResults = () => {
    if (running) return;
    setSelected(null);
    store.reset();
  };

  const startResize = (side: 'left' | 'right') => (down: React.MouseEvent) => {
    down.preventDefault();
    const move = (e: MouseEvent) => {
      const px = side === 'left' ? e.clientX : window.innerWidth - e.clientX;
      setWidths((w) => ({ ...w, [side]: Math.max(200, Math.min(px, 640)) }));
    };
    const up = () => {
      document.removeEventListener('mousemove', move);
      document.removeEventListener('mouseup', up);
    };
    document.addEventListener('mousemove', move);
    document.addEventListener('mouseup', up);
  };

  const menus: MenuItem[] = [
    {
      name: 'File',
      items: [
        { name: 'Add wordlist…', onClick: addWordlists },
        { name: 'Export results as', items: EXPORT_FORMATS.map((f) => ({ name: f, onClick: () => doExport(f) })) },
        { name: 'Exit', onClick: () => getCurrentWindow().close() },
      ],
    },
    {
      name: 'Edit',
      items: [
        { name: 'Find in results  (Ctrl+F)', onClick: focusSearch },
        { name: 'Clear results', onClick: clearResults },
        { name: 'Reset all settings', onClick: () => setCfg(DEFAULTS) },
      ],
    },
    {
      name: 'View',
      items: [
        {
          name: 'Theme',
          items: Object.keys(THEMES).map((k) => ({
            name: `${k === themeKey ? '✓' : ' '} ${THEMES[k].Name}`,
            onClick: () => setThemeKey(k),
          })),
        },
        { name: 'Expand all', onClick: () => store.setAllOpen(true) },
        { name: 'Collapse all', onClick: () => store.setAllOpen(false) },
        { name: `Zoom in  (Ctrl +)`, onClick: () => zoomBy(0.1) },
        { name: `Zoom out  (Ctrl -)`, onClick: () => zoomBy(-0.1) },
        { name: `Reset zoom  (Ctrl 0)  ·  ${Math.round(zoom * 100)}%`, onClick: () => zoomBy(0) },
        { name: 'Fullscreen  (F11)', onClick: toggleFullscreen },
      ],
    },
    {
      name: 'Help',
      items: [
        { name: 'Documentation', onClick: () => { openBrowser(REPO_URL).catch(() => {}); } },
        { name: 'Keyboard shortcuts', onClick: () => setModal('keys') },
        { name: 'About FFIG', onClick: () => setModal('about') },
      ],
    },
  ];

  const bgHex = theme.MasterBgColor.replace('#', '');
  const isDark = parseInt(bgHex.slice(0, 2), 16) + parseInt(bgHex.slice(2, 4), 16) + parseInt(bgHex.slice(4, 6), 16) < 384;
  const themeVars = {
    colorScheme: isDark ? 'dark' : 'light',
    '--helper-bg': theme.HelperBgColor,
    '--launch-bg': theme.LaunchButtonBgColor,
    '--accent': theme.HelperTextColor,
    '--master-bg': theme.MasterBgColor,
    '--master-text': theme.MasterTextColor,
    '--header-bg': theme.HeaderBgColor,
    '--bottom-bg': theme.BottomBgColor,
    '--ghost-text': theme.GhostTextColor,
    '--status-2xx': theme._2xxTextColor,
    '--status-3xx': theme._3xxTextColor,
    '--status-4xx': theme._4xxTextColor,
    '--status-5xx': theme._5xxTextColor,
  } as CSSProperties;

  const warnings = cautions(cfg);
  const state = store.stats.state;
  const emptyText =
    state === 'idle' ? 'Add a wordlist, enter a URL with FUZZ where the words should go, and press Start.'
      : state === 'running' ? 'Scanning. Nothing has matched yet.'
        : state === 'failed' ? 'The scan failed. The Log tab has the details.'
          : 'The scan finished and nothing matched.';

  return (
    <div className="app" style={themeVars} spellCheck={false}>
      <nav className="menubar">
        {menus.map((m) => <Menu key={m.name} item={m} top />)}
      </nav>

      <header className="toolbar">
        <select className="method" value={cfg.method} onChange={(e) => set('method', e.target.value)}>
          {['GET', 'HEAD', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS'].map((m) => <option key={m}>{m}</option>)}
        </select>
        <input
          className="url"
          type="text"
          placeholder="https://target.example/FUZZ"
          value={cfg.url}
          onChange={(e) => set('url', e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && start(cfg)}
        />
        {running
          ? <button className="launch stop" onClick={stop}>Stop</button>
          : <button className="launch" onClick={() => start(cfg)}>Start</button>}
      </header>

      {notice && (
        <div className={`notice ${notice.kind}`}>
          <span>{notice.text}</span>
          <button onClick={() => setNotice(null)}>✕</button>
        </div>
      )}

      <main className="panes">
        <aside className="pane config" style={{ width: widths.left }}>
          <Section title="Target" open={!!open.target} onToggle={() => toggleSection('target')}>
            <div className="field">
              <span className="field-label">Wordlists<code>-w</code></span>
              {cfg.wordlists.map((w, i) => (
                <div className="wordlist" key={w.path} title={w.path}>
                  <span className="wordlist-name">{w.name}</span>
                  <input
                    className="wordlist-keyword"
                    value={w.keyword}
                    title="The text in the request that is replaced by words from this list"
                    onChange={(e) => updateWordlist(i, e.target.value.replace(/\s/g, ''))}
                  />
                  <button className="icon-btn" title="Remove" onClick={() => removeWordlist(i)}>✕</button>
                </div>
              ))}
              <button className="btn" onClick={addWordlists}>Add wordlist…</button>
            </div>
            {cfg.wordlists.length > 1 && (
              <Field label="Combine lists" flag="-m" hint={
                cfg.mode === 'clusterbomb' ? 'Every combination of words.'
                  : cfg.mode === 'pitchfork' ? 'Line 1 with line 1, line 2 with line 2.'
                    : 'One position at a time, the others left as written.'}>
                <select value={cfg.mode} onChange={(e) => set('mode', e.target.value)}>
                  <option value="clusterbomb">clusterbomb</option>
                  <option value="pitchfork">pitchfork</option>
                  <option value="sniper">sniper</option>
                </select>
              </Field>
            )}
          </Section>

          <Section title="Speed" open={!!open.speed} onToggle={() => toggleSection('speed')}>
            <Field label="Protocol" hint={
              cfg.protocol === 'h1' ? 'One request per round trip on each connection.'
                : cfg.protocol === 'pipeline' ? 'Several requests per round trip. Much faster on remote targets; falls back by itself if the server cannot take it.'
                  : 'Many requests at once on each connection. Falls back to HTTP/1.1 if the server does not offer HTTP/2.'}>
              <select value={cfg.protocol} onChange={(e) => set('protocol', e.target.value as Protocol)}>
                <option value="h1">HTTP/1.1</option>
                <option value="pipeline">HTTP/1.1 pipelined</option>
                <option value="h2">HTTP/2</option>
              </select>
            </Field>
            {cfg.protocol !== 'h1' && (
              <Field label={cfg.protocol === 'pipeline' ? 'Requests per round trip' : 'Streams per connection'} flag="-p">
                <input type="number" min={1} max={256} placeholder={cfg.protocol === 'pipeline' ? '16' : '100'}
                  value={cfg.depth} onChange={(e) => set('depth', e.target.value)} />
              </Field>
            )}
            <div className="row">
              <Field label="Connections" flag="-t">
                <input type="number" min={1} placeholder="40" value={cfg.connections} onChange={(e) => set('connections', e.target.value)} />
              </Field>
              <Field label="Timeout (s)" flag="-T">
                <input type="number" min={1} placeholder="10" value={cfg.timeout} onChange={(e) => set('timeout', e.target.value)} />
              </Field>
            </div>
            {warnings.map((w) => <div className="caution" key={w}>{w}</div>)}
          </Section>

          <Section title="Request" open={!!open.request} onToggle={() => toggleSection('request')}>
            <Field label="Headers" flag="-H" hint="One per line.">
              <textarea rows={3} placeholder={'Authorization: Bearer …\nX-Tenant: FUZZ'} value={cfg.headers} onChange={(e) => set('headers', e.target.value)} />
            </Field>
            <Field label="Body" flag="-d">
              <textarea rows={2} placeholder='{"user": "FUZZ"}' value={cfg.data} onChange={(e) => set('data', e.target.value)} />
            </Field>
            <Field label="Transform words" flag="-M" hint="For example md5, sha256 or base64.">
              <input type="text" placeholder="none" value={cfg.mutator} onChange={(e) => set('mutator', e.target.value)} />
            </Field>
            <Field label="Proxy" flag="-x">
              <input type="text" placeholder="http://127.0.0.1:8080" value={cfg.proxy} onChange={(e) => set('proxy', e.target.value)} />
            </Field>
            <Check label="Follow redirects" flag="-r" checked={cfg.followRedirects} onChange={(v) => set('followRedirects', v)} />
          </Section>

          <Section title="Matching" open={!!open.matching} onToggle={() => toggleSection('matching')}>
            <Check label="Hide the server's not-found page automatically" checked={cfg.autoFilter} onChange={(v) => set('autoFilter', v)} />
            <div className="row">
              <Field label="Show status" flag="-c">
                <input type="text" placeholder="200,204,301,…" value={cfg.matchCodes} onChange={(e) => set('matchCodes', e.target.value)} />
              </Field>
              <Field label="Hide status" flag="-f">
                <input type="text" placeholder="404,500" value={cfg.filterCodes} onChange={(e) => set('filterCodes', e.target.value)} />
              </Field>
            </div>
            <div className="row">
              <Field label="Show size" flag="-S">
                <input type="text" placeholder="65,130" value={cfg.matchSizes} onChange={(e) => set('matchSizes', e.target.value)} />
              </Field>
              <Field label="Hide size" flag="-F">
                <input type="text" placeholder="0-64,180" value={cfg.filterSizes} onChange={(e) => set('filterSizes', e.target.value)} />
              </Field>
            </div>
          </Section>

          <Section title="Recursion" open={!!open.recursion} onToggle={() => toggleSection('recursion')}>
            <Check label="Scan inside directories that are found" flag="-R" checked={cfg.recursion} onChange={(v) => set('recursion', v)} />
            <Field label="Maximum depth" flag="-D">
              <input type="number" min={0} placeholder="0" disabled={!cfg.recursion} value={cfg.recursionDepth} onChange={(e) => set('recursionDepth', e.target.value)} />
            </Field>
          </Section>
        </aside>

        <div className="resizer" onMouseDown={startResize('left')} />

        <section className="pane results">
          <div className="results-bar">
            <div className="tabs">
              <button className={tab === 'results' ? 'active' : ''} onClick={() => setTab('results')}>Results</button>
              <button className={tab === 'log' ? 'active' : ''} onClick={() => setTab('log')}>Log</button>
            </div>
            {tab === 'results' && (
              <>
                <input className="search" type="text" placeholder="Filter by path" value={search} onChange={(e) => setSearch(e.target.value)} />
                {STATUS_CLASSES.map((c) => store.classCounts[c] > 0 && (
                  <button
                    key={c}
                    className={`chip s-${c}${hidden.has(c) ? ' off' : ''}`}
                    title={hidden.has(c) ? `Show ${c} results` : `Hide ${c} results`}
                    onClick={() => setHidden((h) => {
                      const next = new Set(h);
                      if (next.has(c)) next.delete(c);
                      else next.add(c);
                      return next;
                    })}
                  >
                    {c} <b>{store.classCounts[c].toLocaleString()}</b>
                  </button>
                ))}
                <span className="spacer" />
                <button className="icon-btn" title="Expand all" onClick={() => store.setAllOpen(true)}>⊞</button>
                <button className="icon-btn" title="Collapse all" onClick={() => store.setAllOpen(false)}>⊟</button>
              </>
            )}
          </div>
          {tab === 'log' ? <LogView />
            : store.nodeCount === 0 ? <div className="empty">{emptyText}</div>
              : <TreeView filter={filter} selected={selected} onSelect={setSelected} />}
        </section>

        <div className="resizer" onMouseDown={startResize('right')} />

        <aside className="pane" style={{ width: widths.right }}>
          <div className="pane-title">Details</div>
          <Inspector node={selected} baseUrl={cfg.url} onNotice={(text) => setNotice({ kind: 'info', text })} />
        </aside>
      </main>

      <StatusBar />

      {modal && (
        <div className="modal-backdrop" onClick={() => setModal(null)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            {modal === 'about' ? (
              <>
                <h2>FFIG</h2>
                <p>A fast web content fuzzer. This window is a front end for <code>ffig_core</code>, which does the work.</p>
                <p className="dim">Only scan systems you own or have permission to test.</p>
              </>
            ) : (
              <>
                <h2>Keyboard shortcuts</h2>
                <dl className="keys">
                  <dt>Ctrl+Enter</dt><dd>Start the scan</dd>
                  <dt>Ctrl+F</dt><dd>Filter results</dd>
                  <dt>↑ ↓</dt><dd>Move through results</dd>
                  <dt>← →</dt><dd>Collapse or expand a directory</dd>
                  <dt>Ctrl + / Ctrl -</dt><dd>Zoom in or out by 10%</dd>
                  <dt>Ctrl 0</dt><dd>Reset zoom</dd>
                  <dt>F11</dt><dd>Fullscreen</dd>
                </dl>
              </>
            )}
            <button className="btn" onClick={() => setModal(null)}>Close</button>
          </div>
        </div>
      )}
    </div>
  );
}
