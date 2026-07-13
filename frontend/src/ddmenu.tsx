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
  onAddWordlist: Function,     // <-- NEW
  onRemoveWordlist: Function,   // <-- NEW
  onToggleFullscreen: Function,
  onExportTree: (format: string) => void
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
          elements: ["JSON", "CSV", "TEXT", "PNG", "WEBP", "JPEG", "XML", "PDF", "HTML", "ZIP"].map(fmt => ({
            name: fmt,
            Functions: { OnClickFunction: () => onExportTree(fmt) }
          }))
        },
        { name: "Exit (Alt + F4)" }
      ]
    },
    {
      name: "Edit",
      elements: [
        { name: "Undo (Ctrl+Z)" }, { name: "Redo (Ctrl+Y)" },
        { name: "Copy (Ctrl+C)" }, { name: "Paste (Ctrl+V)" },
        { name: "Clear Fuzzing Tree" }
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
        { name: "FFIG Documentation" }, { name: "Keyboard Shortcuts" },
        { name: "Check for Updates" }, { name: "About FFIG" }
      ]
    }
  ];
