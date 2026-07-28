import { THEMES } from './theme';
export interface ElementsFuncs {
  OnClickFunction?: Function;
  OnHoverFunction?: Function;
}

export interface DropDownElements {
  readonly name: string;
  elements?: Array<DropDownElements>;
  Functions?: ElementsFuncs;
}

export const getTopMenus = (
  activeThemeName: string,
  setTheme: (themeKey: string) => void,
  onAddWordlist: Function,
  onRemoveWordlist: Function,
  onToggleFullscreen: Function,
  onExportTree: (format: string) => void,
  onClearTree: Function,
  onUndo: Function,
  onRedo: Function,
  onCopy: Function,
  onPaste: Function,
  onCheckUpdates: Function,
  onAbout: Function,
  onExit: Function
): DropDownElements[] => [
    {
      name: "File",
      elements: [
        {
          name: "Add Wordlist",
          Functions: { OnClickFunction: onAddWordlist }
        },
        {
          name: "Remove Wordlist",
          Functions: { OnClickFunction: onRemoveWordlist }
        },
        {
          name: "Export Tree As...",
          // Dynamically map all formats to the click handler
          elements: ["JSON", "CSV", "TEXT", "PNG", "JPEG", "XML", "PDF", "HTML", "ZIP"].map(fmt => ({
            name: fmt,
            Functions: { OnClickFunction: () => onExportTree(fmt) }
          }))
        },
        { 
          name: "Exit (Alt + F4)",
          Functions: { OnClickFunction: onExit }
        }
      ]
    },
    {
      name: "Edit",
      elements: [
        { name: "Undo (Ctrl+Z)", Functions: { OnClickFunction: onUndo } }, 
        { name: "Redo (Ctrl+Y)", Functions: { OnClickFunction: onRedo } },
        { name: "Copy (Ctrl+C)", Functions: { OnClickFunction: onCopy } }, 
        { name: "Paste (Ctrl+V)", Functions: { OnClickFunction: onPaste } },
        { name: "Clear Fuzzing Tree", Functions: { OnClickFunction: onClearTree } }
      ]
    },
    {
      name: "Options",
      elements: [
        {
          name: "Themes...",
          elements: Object.keys(THEMES).map(themeKey => {
            const theme = THEMES[themeKey];
            const isSelected = theme.Name === activeThemeName;
            return {
              name: `${isSelected ? '✔' : '\u00A0\u00A0\u00A0'} ${theme.Name}`,
              Functions: {
                OnClickFunction: () => setTheme(themeKey)
              }
            };
          })
        },
        {
          name: "Toggle Fullscreen (F11)",
          Functions: { OnClickFunction: onToggleFullscreen }
        },
        { name: "Preferences" }
      ]
    },
    {
      name: "Help",
      elements: [
        { name: "FFIG Documentation" }, 
        { name: "Keyboard Shortcuts" },
        { name: "Check for Updates", Functions: { OnClickFunction: onCheckUpdates } }, 
        { name: "About FFIG", Functions: { OnClickFunction: onAbout } }
      ]
    }
  ];
