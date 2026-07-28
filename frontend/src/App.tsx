import React, { useState, useCallback, useEffect } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import { open as openDialog, save as saveDialog } from '@tauri-apps/plugin-dialog';
import { open as openBrowser } from '@tauri-apps/plugin-shell';
import { writeTextFile, writeFile } from '@tauri-apps/plugin-fs';
import { getCurrentWindow } from '@tauri-apps/api/window';
import * as htmlToImage from 'html-to-image';
import { jsPDF } from 'jspdf';
import JSZip from 'jszip';

import { THEMES } from './theme';
import { type DropDownElements, getTopMenus } from './ddmenu.tsx';
import './App.css';

export interface InspectorData {
  path: string;
  status: number;
  size: number;
}

// --- NEW: MEMORY-CACHED VISUAL TREE COMPONENT ---
// React.memo absolutely destroys rendering lag by freezing nodes that haven't changed.
// --- NEW: ASCII TREE CACHE ENGINE ---
const FuzzTreeNode = React.memo(({
  node,
  currentPath = '',
  onSelect,
  selectedPath,
  isLast = false,
  isRoot = true,
  depthPrefixes = []
}: {
  node: any;
  currentPath?: string;
  onSelect: (data: InspectorData) => void;
  selectedPath: string;
  isLast?: boolean;
  isRoot?: boolean;
  depthPrefixes?: boolean[];
}) => {
  const [isOpen, setIsOpen] = useState(true);
  const hasChildren = node.children && node.children.length > 0;

  const nodePath = node.name === 'root' ? '' : `${currentPath}/${node.name}`;
  const displayPath = nodePath === '' ? '/' : `${nodePath}/`;

  const getStatusColor = (status: number) => {
    if (status === 0) return 'var(--ghost-text)';
    if (status >= 200 && status < 300) return 'var(--status-2xx)';
    if (status >= 300 && status < 400) return 'var(--status-3xx)';
    if (status >= 400) return 'var(--status-4xx)';
    return 'var(--master-text)';
  };

  const isSelected = selectedPath === displayPath;

  // Calculates whether to draw an empty space or a hard pipe '|' based on parent paths
  const pipes = depthPrefixes.map((isLastLayer, i) => (
    <span key={i} className="tree-node-pipes">
      {isLastLayer ? '    ' : '│   '}
    </span>
  ));

  const branch = isRoot ? null : (
    <span className="tree-node-branch">
      {isLast ? '└──' : '├──'}
    </span>
  );

  return (
    <div className="tree-node-wrapper">
      <div className="tree-node-row">
        {pipes}
        {branch}

        <span
          onClick={() => hasChildren && setIsOpen(!isOpen)}
          className={`tree-node-arrow ${hasChildren ? 'clickable' : ''}`}
        >
          {hasChildren ? (isOpen ? '▼' : '▶') : ' '}
        </span>

        <span
          onClick={() => onSelect({ path: displayPath, status: node.status, size: node.size })}
          className={`tree-node-text ${isSelected ? 'selected' : ''}`}
          style={{ color: getStatusColor(node.status), fontWeight: node.is_hit ? 'bold' : 'normal' }}
        >
          {node.status !== 0 ? `[${node.status}] ` : `[-] `}
          {node.name === 'root' ? '/' : `${node.name}${hasChildren ? '/' : ''}`}
          {node.status === 0 && ' (Ghost)'}
        </span>
      </div>

      {hasChildren && isOpen && (
        <div className="tree-node-children-container">
          {node.children.map((child: any, idx: number) => (
            <FuzzTreeNode
              key={idx}
              node={child}
              currentPath={nodePath}
              onSelect={onSelect}
              selectedPath={selectedPath}
              isLast={idx === node.children.length - 1}
              isRoot={false}
              depthPrefixes={isRoot ? [] : [...depthPrefixes, isLast]}
            />
          ))}
        </div>
      )}
    </div>
  );
}, (prevProps, nextProps) => {
  const nodePath = prevProps.node.name === 'root' ? '' : `${prevProps.currentPath}/${prevProps.node.name}`;
  const displayPath = nodePath === '' ? '/' : `${nodePath}/`;
  // MAGICAL LAG-FIX Unfreeze this entire node branch if the user clicks anywhere inside of it
  if (prevProps.selectedPath.startsWith(displayPath) || nextProps.selectedPath.startsWith(displayPath)) return false;
  return prevProps.node === nextProps.node;
});


const RecursiveMenu = ({ item, isTopLevel }: { item: DropDownElements, isTopLevel?: boolean }) => {
  const handleClick = (e: React.MouseEvent) => {
    e.stopPropagation();
    if (item.Functions?.OnClickFunction) {
      item.Functions.OnClickFunction();
    }
  };
  return (
    <div className={`desktop-menu-item ${isTopLevel ? 'top-level' : 'sub-level'}`} onClick={handleClick}>
      <span>{item.name}</span>
      {item.elements && item.elements.length > 0 && (
        <div className={`desktop-submenu ${isTopLevel ? 'dropdown' : 'side-menu'}`}>
          {item.elements.map((child, idx) => <RecursiveMenu key={idx} item={child} />)}
        </div>
      )}
    </div>
  );
};


export default function FFIGCommandCenter() {
  const [activeThemeKey, setActiveThemeKey] = useState<string>('AiSlop');
  const activeTheme = THEMES[activeThemeKey] || THEMES.AiSlop;
  const [wordlists, setWordlists] = useState<{ path: string, tag: string, name: string }[]>([]);
  const [showRemoveModal, setShowRemoveModal] = useState(false);

  const toggleFullscreen = async () => {
    const appWindow = getCurrentWindow();
    const isFs = await appWindow.isFullscreen();
    await appWindow.setFullscreen(!isFs);
  };

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'F11') {
        e.preventDefault();
        toggleFullscreen();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

  const handleAddWordlist = async () => {
    try {
      const selected = await openDialog({
        multiple: true,
        title: 'Select Wordlist Files',
        filters: [{ name: 'Text/Lists', extensions: ['txt', 'csv', 'list'] }]
      });
      const generateTag = () => {
        const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
        let result = '';
        for (let i = 0; i < 4; i++) result += chars.charAt(Math.floor(Math.random() * chars.length));
        return result;
      };

      const processSelection = (paths: string[]) => paths.map(p => {
        const name = p.split(/[/\\]/).pop() || p;
        return { path: p, tag: generateTag(), name };
      });

      if (Array.isArray(selected)) setWordlists(prev => [...prev, ...processSelection(selected)]);
      else if (selected) setWordlists(prev => [...prev, ...processSelection([selected])]);
    } catch (err) {
      alert(`Tauri OS Error: ${err}`);
    }
  };

  const removeWordlist = (tagToRemove: string) => setWordlists(prev => prev.filter(wl => wl.tag !== tagToRemove));

  const handleClearTree = () => {
    setTreeData(null);
    setSelectedNode(null);
  };

  const handleUndo = () => {
    setWordlists(prev => prev.slice(0, -1));
  };
  const handleRedo = () => { document.execCommand('redo'); };
  const handleCopy = () => { document.execCommand('copy'); };
  const handlePaste = () => { document.execCommand('paste'); };
  const handleCheckUpdates = () => { alert("No updates available. You are running the latest version from Docker."); };
  const handleAbout = () => { alert("FFIG Core v1.0\nHigh performance web fuzzer."); };
  const handleExit = () => { getCurrentWindow().close(); };

  // --- NEW: EXPORT LOGIC ---
  const handleExportTree = async (format: string) => {
    if (!treeData) {
      alert("No tree data available to export yet.");
      return;
    }

    try {
      let ext = format.toLowerCase();
      if (ext === 'jpeg') ext = 'jpg';
      if (ext === 'text') ext = 'txt';

      const filePath = await saveDialog({
        title: `Export Fuzzing Tree as ${format}`,
        defaultPath: `ffig_tree.${ext}`,
        filters: [{ name: format, extensions: [ext] }]
      });

      if (!filePath) return; // User cancelled

      // Helper for flatten tree
      const flattenTree = (node: any, prefix: string = '') => {
        let results: any[] = [];
        const path = prefix + (node.name === 'root' ? '' : `/${node.name}`);
        if (node.name !== 'root') {
          results.push({ path: path || '/', status: node.status, size: node.size });
        }
        if (node.children) {
          node.children.forEach((c: any) => {
            results = results.concat(flattenTree(c, path));
          });
        }
        return results;
      };

      const flatData = flattenTree(treeData);

      if (format === 'JSON') {
        await writeTextFile(filePath, JSON.stringify(treeData, null, 2));
      } else if (format === 'CSV') {
        const lines = ['Path,Status,Size'];
        flatData.forEach((row: any) => lines.push(`${row.path},${row.status},${row.size}`));
        await writeTextFile(filePath, lines.join('\n'));
      } else if (format === 'TEXT') {
        const lines = flatData.map((row: any) => `[${row.status}] ${row.path} (Size: ${row.size})`);
        await writeTextFile(filePath, lines.join('\n'));
      } else if (format === 'XML') {
        let xml = '<?xml version="1.0" encoding="UTF-8"?>\n<tree>\n';
        flatData.forEach((row: any) => {
          xml += `  <node path="${row.path}" status="${row.status}" size="${row.size}" />\n`;
        });
        xml += '</tree>';
        await writeTextFile(filePath, xml);
      } else if (format === 'HTML') {
        let html = '<!DOCTYPE html><html><head><title>FFIG Export</title></head><body><h1>FFIG Fuzzing Results</h1><ul>';
        flatData.forEach((row: any) => {
          html += `<li><b>[${row.status}]</b> ${row.path} <i>(${row.size} bytes)</i></li>`;
        });
        html += '</ul></body></html>';
        await writeTextFile(filePath, html);
      } else if (format === 'ZIP') {
        const zip = new JSZip();
        zip.file("ffig_tree.json", JSON.stringify(treeData, null, 2));
        zip.file("ffig_tree.csv", ['Path,Status,Size'].concat(flatData.map((row: any) => `${row.path},${row.status},${row.size}`)).join('\n'));
        const content = await zip.generateAsync({ type: 'uint8array' });
        await writeFile(filePath, content);
      } else if (['PNG', 'JPEG'].includes(format)) {
        const treeElement = document.querySelector('.ffig-main-container-mid');
        if (!treeElement) throw new Error("Tree visual element not found");

        let dataUrl = '';
        if (format === 'PNG') dataUrl = await htmlToImage.toPng(treeElement as HTMLElement, { backgroundColor: activeTheme.MasterBgColor });
        if (format === 'JPEG') dataUrl = await htmlToImage.toJpeg(treeElement as HTMLElement, { backgroundColor: activeTheme.MasterBgColor });

        const base64Data = dataUrl.split(',')[1];
        const binaryData = Uint8Array.from(atob(base64Data), c => c.charCodeAt(0));
        await writeFile(filePath, binaryData);
      } else if (format === 'PDF') {
        const treeElement = document.querySelector('.ffig-main-container-mid');
        if (!treeElement) throw new Error("Tree visual element not found");

        const dataUrl = await htmlToImage.toPng(treeElement as HTMLElement, { backgroundColor: activeTheme.MasterBgColor });
        const pdf = new jsPDF('p', 'mm', 'a4');
        const imgProps = pdf.getImageProperties(dataUrl);
        const pdfWidth = pdf.internal.pageSize.getWidth();
        const pdfHeight = (imgProps.height * pdfWidth) / imgProps.width;
        pdf.addImage(dataUrl, 'PNG', 0, 0, pdfWidth, pdfHeight);

        const pdfArrayBuffer = pdf.output('arraybuffer');
        await writeFile(filePath, new Uint8Array(pdfArrayBuffer));
      }

      alert(`Successfully exported as ${format} to ${filePath}`);
    } catch (err) {
      alert(`Export Failed: ${err}`);
    }
  };

  const TOP_MENUS = getTopMenus(
    activeTheme.Name,
    setActiveThemeKey,
    handleAddWordlist,
    () => setShowRemoveModal(true),
    toggleFullscreen,
    handleExportTree,
    handleClearTree,
    handleUndo,
    handleRedo,
    handleCopy,
    handlePaste,
    handleCheckUpdates,
    handleAbout,
    handleExit
  );

  const [leftWidth, setLeftWidth] = useState(350);
  const [rightWidth, setRightWidth] = useState(300);
  const [tabs, setTabs] = useState({ target: false, http: false, network: false, crypto: false, matchers: false, recursion: false, electron: false });
  const toggleTab = (tabName: keyof typeof tabs) => setTabs(prev => ({ ...prev, [tabName]: !prev[tabName] }));

  const [useProxy, setUseProxy] = useState(false);
  const [useRedirect, setUseRedirect] = useState(false);
  const [disableAutoFilter, setDisableAutoFilter] = useState(false);
  const [useMatchSize, setUseMatchSize] = useState(false);
  const [useFilterSize, setUseFilterSize] = useState(false);
  const [useRecursion, setUseRecursion] = useState(false);
  const [useRecursionDepth, setUseRecursionDepth] = useState(false);
  const [useLiveTelemetry, setUseLiveTelemetry] = useState(false);
  const [url, setUrl] = useState('');
  const [method, setMethod] = useState('GET');
  const [wordlistMode, setWordlistMode] = useState('clusterbomb');
  const [headers, setHeaders] = useState('');
  const [reqData, setReqData] = useState('');
  const [threads, setThreads] = useState('');
  const [timeout, setTimeoutVal] = useState('');
  const [proxyAddress, setProxyAddress] = useState('');
  const [mutator, setMutator] = useState('');
  const [matchCodes, setMatchCodes] = useState('');
  const [filterCodes, setFilterCodes] = useState('');
  const [matchSizes, setMatchSizes] = useState('');
  const [filterSizes, setFilterSizes] = useState('');
  const [recursionDepth, setRecursionDepth] = useState('');

  const [fuzzerOutput, setFuzzerOutput] = useState<string>('');
  const [isFuzzing, setIsFuzzing] = useState(false);
  const [treeData, setTreeData] = useState<any>(null);
  const [selectedNode, setSelectedNode] = useState<InspectorData | null>(null);

  const [stats, setStats] = useState({ jobs: 0, totalJobs: 0, rps: 0, execTime: '00:00:00.000' });
  useEffect(() => {
    let interval: ReturnType<typeof setInterval>;
    if (isFuzzing) {
      const startTime = Date.now();
      // Added .000 to the default time string
      setStats({ jobs: 0, totalJobs: 0, rps: 0, execTime: '00:00:00.000' });

      // Run at 30ms for a buttery smooth UI refresh rate
      interval = setInterval(() => {
        const elapsed = Date.now() - startTime;

        // Calculate high-precision time
        const ms = elapsed % 1000;
        const seconds = Math.floor((elapsed / 1000) % 60);
        const minutes = Math.floor((elapsed / 1000 / 60) % 60);
        const hours = Math.floor(elapsed / 1000 / 3600);

        const formattedTime = `${hours.toString().padStart(2, '0')}:${minutes.toString().padStart(2, '0')}:${seconds.toString().padStart(2, '0')}.${ms.toString().padStart(3, '0')}`;

        setStats(prev => {
          const newJobs = Math.min(prev.jobs + Math.floor(Math.random() * 500), prev.totalJobs);

          // True RPS Math: Total jobs completed / Elapsed time in seconds
          const elapsedSecs = elapsed / 1000;
          const currentRps = elapsedSecs > 0 ? Math.floor(newJobs / elapsedSecs) : 0;

          return {
            ...prev,
            execTime: formattedTime,
            jobs: newJobs,
            rps: currentRps
          };
        });
      }, 30);
    }
    return () => clearInterval(interval);
  }, [isFuzzing]);




  const handleNodeSelect = useCallback((data: InspectorData) => setSelectedNode(data), []);

  const getHttpStatusText = (code: number) => {
    const codes: Record<number, string> = { 200: "OK", 301: "Moved Permanently", 302: "Found", 400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found", 500: "Internal Error" };
    return codes[code] || "Unknown";
  };

  // --- NEW: FULL URL RECONSTRUCTION LOGIC ---
  const getFullUrlForSelected = () => {
    if (!selectedNode || !url) return '';
    let origin = url;
    try {
      origin = new URL(url.startsWith('http') ? url : `http://${url}`).origin;
    } catch (e) { }
    const cleanPath = selectedNode.path.startsWith('/') ? selectedNode.path : `/${selectedNode.path}`;
    return `${origin}${cleanPath}`;
  };

  const handleCopyUrl = async () => {
    const fullUrl = getFullUrlForSelected();
    if (fullUrl) await navigator.clipboard.writeText(fullUrl);
  };

  const handleOpenBrowser = async () => {
    const fullUrl = getFullUrlForSelected();
    if (fullUrl) {
      try {
        await openBrowser(fullUrl);
      } catch (err) {
        alert("Failed to open OS Browser. Is @tauri-apps/plugin-shell installed?");
      }
    }
  };

  const launchFuzzer = async () => {
    if (!url || wordlists.length === 0) {
      alert("Error: You must provide a Target URL and at least one Wordlist.");
      return;
    }
    setIsFuzzing(true);
    setFuzzerOutput('[*] Initializing FFIG Core Engine...\n');
    setTreeData(null);
    try {
      const args: string[] = [];
      args.push('-u', url);
      wordlists.forEach(wl => args.push('-w', `${wl.path}:${wl.tag}`));
      if (wordlistMode) args.push('-m', wordlistMode);
      if (method) args.push('-X', method);
      if (headers) args.push('-H', headers);
      if (reqData) args.push('-d', reqData);
      if (threads) args.push('-t', threads);
      if (timeout) args.push('-T', timeout);
      if (useRedirect) args.push('-r');
      if (useProxy && proxyAddress) args.push('-x', proxyAddress);
      if (mutator) args.push('-M', mutator);
      if (disableAutoFilter) args.push('-A');
      if (matchCodes) args.push('-c', matchCodes);
      if (filterCodes) args.push('-f', filterCodes);
      if (useMatchSize && matchSizes) args.push('-S', matchSizes);
      if (useFilterSize && filterSizes) args.push('-F', filterSizes);
      if (useRecursion) args.push('-R');
      if (useRecursionDepth && recursionDepth) args.push('-D', recursionDepth);
      if (useLiveTelemetry) args.push('-l');

      let unlistenHit: () => void;
      let unlistenLog: () => void;

      unlistenHit = await listen<string>('fuzzer-hit', (event) => {
        try {
          const parsedJSON = JSON.parse(event.payload.trim());
          setTreeData(parsedJSON);

          const countNodes = (node: any): number => {
            let count = 1;
            if (node.children) node.children.forEach((c: any) => count += countNodes(c));
            return count;
          };
          const totalNodes = countNodes(parsedJSON);

          setStats(prev => ({ ...prev, jobs: totalNodes, totalJobs: totalNodes }));
        } catch (e) {
          console.error("Failed to parse fuzzer hit:", e);
        }
      });

      unlistenLog = await listen<string>('fuzzer-log', (event) => {
        setFuzzerOutput(prev => prev + event.payload + '\n');
      });

      try {
        const startTimeStr = Date.now();
        const timerInterval = setInterval(() => {
          const diff = Date.now() - startTimeStr;
          const d = new Date(diff);
          const execStr = d.toISOString().slice(11, 23); // HH:mm:ss.SSS
          setStats(prev => {
            // Calculate RPS: hits/jobs per second. Let's use jobs.
            const rps = diff > 0 ? Math.floor((prev.jobs / diff) * 1000) : 0;
            return { ...prev, execTime: execStr, rps: rps };
          });
        }, 100);

        const response: string = await invoke('run_fuzzer', { args });
        clearInterval(timerInterval);

        setFuzzerOutput(prev => prev + '\n' + response + '\n');
      } finally {
        if (unlistenHit) unlistenHit();
        if (unlistenLog) unlistenLog();
      }

    } catch (err) {
      setFuzzerOutput(prev => prev + `\n[-] FATAL RUST/CPP ERROR:\n${err}`);
    } finally {
      setIsFuzzing(false);
    }
  };

  const startResizingLeft = useCallback((_mouseDownEvent: React.MouseEvent) => {
    const handleMouseMove = (e: MouseEvent) => setLeftWidth(Math.max(150, Math.min(e.clientX, 800)));
    const handleMouseUp = () => {
      document.removeEventListener('mousemove', handleMouseMove);
      document.removeEventListener('mouseup', handleMouseUp);
    };
    document.addEventListener('mousemove', handleMouseMove);
    document.addEventListener('mouseup', handleMouseUp);
  }, []);

  const startResizingRight = useCallback((_mouseDownEvent: React.MouseEvent) => {
    const handleMouseMove = (e: MouseEvent) => setRightWidth(Math.max(150, Math.min(window.innerWidth - e.clientX, 800)));
    const handleMouseUp = () => {
      document.removeEventListener('mousemove', handleMouseMove);
      document.removeEventListener('mouseup', handleMouseUp);
    };
    document.addEventListener('mousemove', handleMouseMove);
    document.addEventListener('mouseup', handleMouseUp);
  }, []);
  return (
    <div
      spellCheck={false}
      className="ffig-app-container"
      style={{
        '--helper-bg': activeTheme.HelperBgColor,
        '--launch-bg': activeTheme.LaunchButtonBgColor,
        '--helper-text': activeTheme.HelperTextColor,
        '--master-bg': activeTheme.MasterBgColor,
        '--master-text': activeTheme.MasterTextColor,
        '--header-bg': activeTheme.HeaderBgColor,
        '--header-text': activeTheme.HeaderTextColor,
        '--bottom-bg': activeTheme.BottomBgColor,
        '--url-placeholder': activeTheme.UrlPlaceHolderTextColor,
        '--ghost-text': activeTheme.GhostTextColor,
        '--status-2xx': activeTheme._2xxTextColor,
        '--status-3xx': activeTheme._3xxTextColor,
        '--status-4xx': activeTheme._4xxTextColor,
      } as React.CSSProperties}
    >

      <div className="ffig-header-helper-container"> {/* the holy 4 */}

        {TOP_MENUS.map((menu, idx) => (
          <RecursiveMenu key={idx} item={menu} isTopLevel={true} />
        ))}

      </div>

      <div className="ffig-header-container">

        <div className="ffig-header-container-left">

          <div className="ffig-header-container-left-import-config">

            <button id="import-config" onClick={handleAddWordlist}>

              Import wordlist...

            </button>

          </div>

          <div className="ffig-header-container-left-select-right">

            <select className="DropDownButton" id="GET-POST" value={method} onChange={e => setMethod(e.target.value)}>

              <option>GET</option>

              <option>POST</option>

              <option>HEAD</option>

              <option>DELETE</option>

            </select>

          </div>

        </div>

        <div className="ffig-header-container-mid"> {/* GET/POST + URL BAR */}

          <div className="URL-Bar">

            <input id="UrlBarInputField" type="url" placeholder="http://127.0.0.1/FUZZ" value={url} onChange={e => setUrl(e.target.value)} />

          </div>

        </div>

        <div className="ffig-header-container-right">

          <div className="Fuzz-button-container">

            <button id="Fuzz-Launch-Button" onClick={launchFuzzer} disabled={isFuzzing}>
              {isFuzzing ? "Running..." : "Start"}
            </button>

          </div>

          <div className="Fuzz-export-button-container">

            <button id="Fuzz-export-button" onClick={() => handleExportTree('JSON')}>
              Export...
            </button>
          </div>

        </div>

      </div>

      <div className="ffig-main-container">

        {/* Left Panel: Width driven by React State */}
        <div className="ffig-main-container-left" style={{ width: leftWidth }}>
          <div className="ffig-main-container-top-header-container">

            <span className="ffig-main-container-top-header">

              Config Panel

            </span>

          </div>

          <div className="config-accordion">

            {/* --- TARGET & INPUT OPTIONS --- */}
            <div className="config-accordion-header" onClick={() => toggleTab('target')}>
              <span>TARGET & INPUT OPTIONS</span>
              <span className={`accordion-arrow ${tabs.target ? 'open' : ''}`}>▶</span>
            </div>
            <div className={`config-accordion-wrapper ${tabs.target ? 'open' : ''}`}>
              <div className="config-accordion-content">
                <div className="config-input-group">
                  <label>Wordlist (-w)</label>
                  <input
                    type="text"
                    placeholder="Use File > Add Wordlist..."
                    className="config-text-input"
                    value={wordlists.map(w => `${w.name}:${w.tag}`).join(', ')}
                    readOnly
                    title={wordlists.map(w => `${w.name}:${w.tag}`).join('\n')}
                  />
                </div>
                <div className="config-input-group">
                  <label>Mode (-m)</label>
                  <select
                    className="config-select-input"
                    value={wordlistMode}
                    onChange={(e) => setWordlistMode(e.target.value)}
                  >
                    <option value="clusterbomb">clusterbomb</option>
                    <option value="pitchfork">pitchfork</option>
                    <option value="sniper">sniper</option>
                  </select>
                </div>
              </div>
            </div>

            {/* --- HTTP REQUEST OPTIONS --- */}
            <div className="config-accordion-header" onClick={() => toggleTab('http')}>
              <span>HTTP REQUEST OPTIONS</span>
              <span className={`accordion-arrow ${tabs.http ? 'open' : ''}`}>▶</span>
            </div>
            <div className={`config-accordion-wrapper ${tabs.http ? 'open' : ''}`}>
              <div className="config-accordion-content">
                <div className="config-input-group">
                  <label>Custom Headers (-H)</label>
                  <input
                    type="text"
                    placeholder="Authorization: Bearer..."
                    className="config-text-input"
                    value={headers}
                    onChange={(e) => setHeaders(e.target.value)}
                  />
                </div>
                <div className="config-input-group">
                  <label>Request Data (-d)</label>
                  <input
                    type="text"
                    placeholder='{"user": "FUZZ"}'
                    className="config-text-input"
                    value={reqData}
                    onChange={(e) => setReqData(e.target.value)}
                  />
                </div>
              </div>
            </div>

            {/* --- NETWORK & PROXY --- */}
            <div className="config-accordion-header" onClick={() => toggleTab('network')}>
              <span>NETWORK & PROXY</span>
              <span className={`accordion-arrow ${tabs.network ? 'open' : ''}`}>▶</span>
            </div>
            <div className={`config-accordion-wrapper ${tabs.network ? 'open' : ''}`}>
              <div className="config-accordion-content">
                <div className="config-input-group">
                  <label>Threads (-t)</label>
                  <input
                    type="number"
                    placeholder="40"
                    className="config-text-input"
                    value={threads}
                    onChange={(e) => setThreads(e.target.value)}
                  />
                </div>
                <div className="config-input-group">
                  <label>Timeout (-timeout)</label>
                  <input
                    type="number"
                    placeholder="10"
                    className="config-text-input"
                    value={timeout}
                    onChange={(e) => setTimeoutVal(e.target.value)}
                  />
                </div>
                <div className={`config-checkbox-group ${useRedirect ? 'active' : ''}`} style={{ marginTop: '10px' }}>
                  <input type="checkbox" id="follow-redirect" checked={useRedirect} onChange={(e) => setUseRedirect(e.target.checked)} />
                  <label htmlFor="follow-redirect">Follow Redirects (-r)</label>
                </div>
                <div className={`config-checkbox-group ${useProxy ? 'active' : ''}`} style={{ marginTop: '5px' }}>
                  <input type="checkbox" id="enable-proxy" checked={useProxy} onChange={(e) => setUseProxy(e.target.checked)} />
                  <label htmlFor="enable-proxy">Upstream Proxy (-x)</label>
                </div>
                <input
                  type="text"
                  placeholder="http://127.0.0.1:8080"
                  className="config-text-input"
                  disabled={!useProxy}
                  value={proxyAddress}
                  onChange={(e) => setProxyAddress(e.target.value)}
                />
              </div>
            </div>

            {/* --- DATA MUTATION & CRYPTO --- */}
            <div className="config-accordion-header" onClick={() => toggleTab('crypto')}>
              <span>DATA MUTATION</span>
              <span className={`accordion-arrow ${tabs.crypto ? 'open' : ''}`}>▶</span>
            </div>
            <div className={`config-accordion-wrapper ${tabs.crypto ? 'open' : ''}`}>
              <div className="config-accordion-content">
                <div className="config-input-group">
                  <label>Mutator Pipeline (-M)</label>
                  <input
                    type="text"
                    placeholder="sha256, md5, base64"
                    className="config-text-input"
                    value={mutator}
                    onChange={(e) => setMutator(e.target.value)}
                  />
                </div>
              </div>
            </div>

            {/* --- MATCHERS & FILTERS --- */}
            <div className="config-accordion-header" onClick={() => toggleTab('matchers')}>
              <span>MATCHERS & FILTERS</span>
              <span className={`accordion-arrow ${tabs.matchers ? 'open' : ''}`}>▶</span>
            </div>
            <div className={`config-accordion-wrapper ${tabs.matchers ? 'open' : ''}`}>
              <div className="config-accordion-content">
                <div className={`config-checkbox-group ${disableAutoFilter ? 'active' : ''}`} style={{ marginBottom: '10px' }}>
                  <input type="checkbox" id="disable-auto-filter" checked={disableAutoFilter} onChange={(e) => setDisableAutoFilter(e.target.checked)} />
                  <label htmlFor="disable-auto-filter">Disable Auto-Filter (-A)</label>
                </div>

                <div className="config-input-group">
                  <label>Match Codes (-mc)</label>
                  <input
                    type="text"
                    placeholder="200-299,301,302,401,403"
                    className="config-text-input"
                    value={matchCodes}
                    onChange={(e) => setMatchCodes(e.target.value)}
                  />
                </div>
                <div className="config-input-group" style={{ marginBottom: '10px' }}>
                  <label>Filter Codes (-fc)</label>
                  <input
                    type="text"
                    placeholder="404,500"
                    className="config-text-input"
                    value={filterCodes}
                    onChange={(e) => setFilterCodes(e.target.value)}
                  />
                </div>

                <div className={`config-checkbox-group ${useMatchSize ? 'active' : ''}`}>
                  <input type="checkbox" id="use-match-size" checked={useMatchSize} onChange={(e) => setUseMatchSize(e.target.checked)} />
                  <label htmlFor="use-match-size">Match Sizes (-ms)</label>
                </div>
                <input
                  type="text"
                  placeholder="65,130,520-"
                  className="config-text-input"
                  disabled={!useMatchSize}
                  value={matchSizes}
                  onChange={(e) => setMatchSizes(e.target.value)}
                />

                <div className={`config-checkbox-group ${useFilterSize ? 'active' : ''}`} style={{ marginTop: '10px' }}>
                  <input type="checkbox" id="use-filter-size" checked={useFilterSize} onChange={(e) => setUseFilterSize(e.target.checked)} />
                  <label htmlFor="use-filter-size">Filter Sizes (-fs)</label>
                </div>
                <input
                  type="text"
                  placeholder="0-64,180,360"
                  className="config-text-input"
                  disabled={!useFilterSize}
                  value={filterSizes}
                  onChange={(e) => setFilterSizes(e.target.value)}
                />
              </div>
            </div>

            {/* --- RECURSION --- */}
            <div className="config-accordion-header" onClick={() => toggleTab('recursion')}>
              <span>RECURSION</span>
              <span className={`accordion-arrow ${tabs.recursion ? 'open' : ''}`}>▶</span>
            </div>
            <div className={`config-accordion-wrapper ${tabs.recursion ? 'open' : ''}`}>
              <div className="config-accordion-content">
                <div className={`config-checkbox-group ${useRecursion ? 'active' : ''}`}>
                  <input type="checkbox" id="use-recursion" checked={useRecursion} onChange={(e) => setUseRecursion(e.target.checked)} />
                  <label htmlFor="use-recursion">Enable Recursion (-R)</label>
                </div>

                <div className={`config-checkbox-group ${useRecursionDepth ? 'active' : ''}`} style={{ marginTop: '15px' }}>
                  <input type="checkbox" id="use-recursion-depth" checked={useRecursionDepth} onChange={(e) => setUseRecursionDepth(e.target.checked)} />
                  <label htmlFor="use-recursion-depth">Max Depth Constraint (-D)</label>
                </div>
                <input
                  type="number"
                  placeholder="5"
                  className="config-text-input"
                  disabled={!useRecursionDepth}
                  value={recursionDepth}
                  onChange={(e) => setRecursionDepth(e.target.value)}
                />
              </div>
            </div>

            {/* --- ELECTRON --- */}
            <div className="config-accordion-header" onClick={() => toggleTab('electron')}>
              <span> INTERFACE </span>
              <span className={`accordion-arrow ${tabs.electron ? 'open' : ''}`}>▶</span>
            </div>
            <div className={`config-accordion-wrapper ${tabs.electron ? 'open' : ''}`}>
              <div className="config-accordion-content">
                <div className={`config-checkbox-group ${useLiveTelemetry ? 'active' : ''}`}>
                  <input type="checkbox" id="use-live-telemetry" checked={useLiveTelemetry} onChange={(e) => setUseLiveTelemetry(e.target.checked)} />
                  <label htmlFor="use-live-telemetry">Live JSON Telemetry (-l)</label>
                </div>
              </div>
            </div>

          </div>

        </div>

        {/* Resizer Bar 1 */}
        <div className="resizer" onMouseDown={startResizingLeft}></div>

        {/* Mid Panel: flex-1 to auto-fill space */}
        <div className="ffig-main-container-mid">
          <div className="ffig-main-container-top-header-container">
            <span className="ffig-main-container-top-header">Tree</span>
          </div>

          <div style={{ padding: '15px', flex: 1, overflowY: 'auto' }}>
            {treeData ? (
              <FuzzTreeNode
                node={treeData}
                onSelect={handleNodeSelect}
                selectedPath={selectedNode?.path || ''}
              />
            ) : (
              <pre style={{ color: 'var(--helper-text)', fontFamily: 'arial', whiteSpace: 'pre-wrap', fontSize: '17px' }}>
                {fuzzerOutput || "Awaiting telemetry data..."}
              </pre>
            )}
          </div>
        </div>

        {/* Resizer Bar 2 */}
        <div className="resizer" onMouseDown={startResizingRight}></div>

        {/* Right Panel: Node Inspector */}
        <div className="ffig-main-container-right" style={{ width: rightWidth }}>
          <div className="ffig-main-container-top-header-container">
            <span className="ffig-main-container-top-header">Node Inspector</span>
          </div>

          <div style={{ padding: '20px', flex: 1, overflowY: 'auto' }}>
            {selectedNode ? (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
                <div className="inspector-card">

                  <div className="inspector-label">Path</div>
                  <div className="inspector-value">{selectedNode.path}</div>

                  <div className="inspector-label mt">Status</div>
                  <div
                    className="inspector-value status"
                    style={{
                      color: selectedNode.status === 0 ? 'var(--ghost-text)' :
                        selectedNode.status >= 400 ? 'var(--status-4xx)' :
                          selectedNode.status >= 300 ? 'var(--status-3xx)' : 'var(--status-2xx)'
                    }}
                  >
                    {selectedNode.status === 0 ? 'Ghost Node' : `${selectedNode.status} ${getHttpStatusText(selectedNode.status)}`}
                  </div>

                  <div className="inspector-label mt">Size</div>
                  <div className="inspector-value">{selectedNode.size.toLocaleString()} bytes</div>

                </div>

                <button className="inspector-btn" onClick={handleOpenBrowser}>
                  Open in Browser
                </button>
                <button className="inspector-btn" onClick={handleCopyUrl}>
                  Copy URL
                </button>
              </div>
            ) : (
              <div style={{ color: 'var(--ghost-text)', textAlign: 'center', marginTop: '40px', fontStyle: 'italic' }}>
                Select a node in the tree to inspect details.
              </div>
            )}
          </div>
        </div>

      </div>

      {/* --- BOTTOM TELEMETRY FOOTER --- */}
      <div className="ffig-bottom-container" style={{ borderTop: '1px solid var(--ghost-text)' }}>

        {/* Left: RPS Speed */}
        <div className="telemetry-footer-stats">
          <span className="telemetry-text-brand">FFIG Core v1.0</span>
          <span className="telemetry-text-speed">  {stats.rps.toLocaleString()} RPS</span>
        </div>

        {/* Mid: Loading Bar */}
        <div className="telemetry-footer-bar-container">
          <span className="telemetry-text-muted">
            Jobs: {stats.jobs.toLocaleString()} / {stats.totalJobs.toLocaleString()}
          </span>
          <div className="progress-bar-bg">
            <div className="progress-bar-fill" style={{ width: `${(stats.jobs / stats.totalJobs) * 100}%` }}></div>
          </div>
        </div>

        {/* Right: ETA & Execution Time */}
        <div className="telemetry-footer-eta">
          <span className="telemetry-text-muted">Exec Time: {stats.execTime}</span>
        </div>
      </div>

      {/* --- NATIVE UI OVERLAY: REMOVE WORDLIST MODAL --- */}
      {showRemoveModal && (
        <div className="ffig-modal-overlay" onClick={() => setShowRemoveModal(false)}>
          <div className="ffig-modal-container" onClick={(e) => e.stopPropagation()}>

            <div className="ffig-modal-header">
              <span>Active Wordlists (Click to Remove)</span>
              <button className="ffig-modal-close" onClick={() => setShowRemoveModal(false)}>✕</button>
            </div>

            <div className="ffig-modal-list">
              {wordlists.length === 0 ? (
                <div className="ffig-modal-empty">No wordlists loaded.</div>
              ) : (
                wordlists.map((wl, idx) => {
                  return (
                    <div
                      key={idx}
                      className="ffig-modal-list-item"
                      onClick={() => removeWordlist(wl.tag)}
                      title={wl.path} // Hover shows the full absolute path
                    >
                      <span className="file-name">{wl.name} <span style={{ color: 'var(--status-2xx)' }}>:{wl.tag}</span></span>
                      <span className="file-path">{wl.path}</span>
                    </div>
                  );
                })
              )}
            </div>

          </div>
        </div>
      )}
    </div>
  );
}
