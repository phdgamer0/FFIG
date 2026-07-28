const fs = require('fs');
let code = fs.readFileSync('App.tsx', 'utf-8');

// 1. Change wordlists type
code = code.replace(
  'const [wordlists, setWordlists] = useState<string[]>([]);',
  'const [wordlists, setWordlists] = useState<{path: string, tag: string, name: string}[]>([]);'
);

// 2. Add random tag generator in handleAddWordlist
code = code.replace(
  `      if (Array.isArray(selected)) setWordlists(prev => Array.from(new Set([...prev, ...selected])));\n      else if (selected) setWordlists(prev => Array.from(new Set([...prev, selected])));`,
  `      const generateTag = () => {
        const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
        let result = '';
        for(let i=0; i<4; i++) result += chars.charAt(Math.floor(Math.random() * chars.length));
        return result;
      };
      
      const processSelection = (paths: string[]) => paths.map(p => {
        const name = p.split(/[/\\\\]/).pop() || p;
        return { path: p, tag: generateTag(), name };
      });
      
      if (Array.isArray(selected)) setWordlists(prev => [...prev, ...processSelection(selected)]);
      else if (selected) setWordlists(prev => [...prev, ...processSelection([selected])]);`
);

// 3. removeWordlist fix
code = code.replace(
  `const removeWordlist = (pathToRemove: string) => setWordlists(prev => prev.filter(path => path !== pathToRemove));`,
  `const removeWordlist = (tagToRemove: string) => setWordlists(prev => prev.filter(wl => wl.tag !== tagToRemove));`
);

// 4. handleUndo fix
code = code.replace(
  `const handleUndo = () => {\n    setWordlists(prev => prev.slice(0, -1));\n  };`,
  `const handleUndo = () => {\n    setWordlists(prev => prev.slice(0, -1));\n  };`
);

// 5. launchFuzzer args.push
code = code.replace(
  `      wordlists.forEach(wl => args.push('-w', \`\${wl}:FUZZ\`));`,
  `      wordlists.forEach(wl => args.push('-w', \`\${wl.path}:\${wl.tag}\`));`
);

// 6. wordlist mode selection and input field
code = code.replace(
  `value={wordlists.join(', ')}`,
  `value={wordlists.map(w => \`\${w.name}:\${w.tag}\`).join(', ')}`
);

code = code.replace(
  `title={wordlists.join('\\n')}`,
  `title={wordlists.map(w => \`\${w.name}:\${w.tag}\`).join('\\n')}`
);

// 7. Remove modal mapping
code = code.replace(
  `                wordlists.map((path, idx) => (\n                  <div key={idx} className="ffig-modal-item">\n                    <span className="ffig-modal-item-path" title={path}>\n                      {path}\n                    </span>\n                    <button \n                      className="ffig-modal-item-btn"\n                      onClick={() => removeWordlist(path)}\n                    >\n                      Remove\n                    </button>\n                  </div>\n                ))`,
  `                wordlists.map((wl, idx) => (\n                  <div key={idx} className="ffig-modal-item">\n                    <span className="ffig-modal-item-path" title={wl.path}>\n                      {wl.name} <span style={{color: 'var(--status-2xx)'}}>:{wl.tag}</span>\n                    </span>\n                    <button \n                      className="ffig-modal-item-btn"\n                      onClick={() => removeWordlist(wl.tag)}\n                    >\n                      Remove\n                    </button>\n                  </div>\n                ))`
);

fs.writeFileSync('App.tsx', code);
