// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Yazdan Samari
export type color = string;
export interface Theme {
  readonly Name: string;
  readonly LaunchButtonBgColor: color;
  readonly HelperBgColor: color;
  readonly HelperTextColor: color;
  readonly MasterBgColor: color;
  readonly MasterTextColor: color;
  readonly HeaderBgColor: color;
  readonly HeaderTextColor: color;
  readonly BottomBgColor: color;
  readonly UrlPlaceHolderTextColor: color;
  readonly GhostTextColor: color;
  readonly _2xxTextColor: color;
  readonly _3xxTextColor: color;
  readonly _4xxTextColor: color;
  readonly _5xxTextColor: color;
}
export const THEMES: Record<string, Theme> = {
  HighContrast: {
    Name: "High Contrast",
    LaunchButtonBgColor: "#dc2626",
    HelperBgColor: "#050505",
    HelperTextColor: "#00ff00",
    MasterBgColor: "#000000",
    MasterTextColor: "#e0e0e0",
    HeaderBgColor: "#111111",
    HeaderTextColor: "#00ff00",
    BottomBgColor: "#0a0a0a",
    UrlPlaceHolderTextColor: "#333333",
    GhostTextColor: "#555555",
    _2xxTextColor: "#00ff00", // 200 OK (Green)
    _3xxTextColor: "#eab308", // 301 Redirect (Yellow)
    _4xxTextColor: "#ef4444",  // 403 Forbidden (Red)
    _5xxTextColor: "#d946ef"  // 5xx server errors
  },
  AiSlop: {
    Name: "Ai Slop",
    LaunchButtonBgColor: "#dc2626",
    HelperBgColor: "#111111",
    HelperTextColor: "#32c993",
    MasterBgColor: "#1f2937",
    MasterTextColor: "#d4d6d9",
    HeaderBgColor: "#111827",
    HeaderTextColor: "#00ff00",
    BottomBgColor: "#000000",
    UrlPlaceHolderTextColor: "#333333",
    GhostTextColor: "#747c87",
    _2xxTextColor: "#75e0ba", // 200 OK (Green)
    _3xxTextColor: "#fcdf95", // 301 Redirect (Yellow)
    _4xxTextColor: "#f88181",  // 403 Forbidden (Red)
    _5xxTextColor: "#d8a6f5"  // 5xx server errors
  },
  WindowsLight: {
    Name: "Windows XP Luna",
    LaunchButtonBgColor: "#3c812d", // Classic XP Start Button Green
    HelperBgColor: "#ece9d8",       // Classic XP Menu Bar Cream (Allows black text to be visible)
    HelperTextColor: "#0054e3",     // Classic XP Blue (Highlights GET/POST and hover text perfectly)
    MasterBgColor: "#ffffff",       // Clean white workspace
    MasterTextColor: "#000000",     // Black text for everything
    HeaderBgColor: "#ece9d8",       // Classic XP Toolbar Cream
    HeaderTextColor: "#000000",
    BottomBgColor: "#ece9d8",       // Classic XP Status Bar Cream
    UrlPlaceHolderTextColor: "#aca899", // XP disabled input grey
    GhostTextColor: "#808080",
    _2xxTextColor: "#008000",
    _3xxTextColor: "#eab308",
    _4xxTextColor: "#ff0000",
    _5xxTextColor: "#9333ea"  // 5xx server errors
  },
  WindowsDark: {
    Name: "Windows XP Royale",
    LaunchButtonBgColor: "#3c812d", // Keep the classic green start button feel
    HelperBgColor: "#2b2c2b",       // Royale Noir Menu Bar (Dark Charcoal)
    HelperTextColor: "#4580c4",     // A soft Royale blue for GET/POST and hover states
    MasterBgColor: "#1e1e1e",       // Dark workspace
    MasterTextColor: "#d4d4d4",     // Light grey text (Reads well on Dark Charcoal and Workspace)
    HeaderBgColor: "#383938",       // Royale Noir lighter grey toolbar
    HeaderTextColor: "#ffffff",
    BottomBgColor: "#2b2c2b",       // Royale Noir Status Bar
    UrlPlaceHolderTextColor: "#7a7a7a",
    GhostTextColor: "#6b6b6b",
    _2xxTextColor: "#4ade80",
    _3xxTextColor: "#facc15",
    _4xxTextColor: "#f87171",
    _5xxTextColor: "#c084fc"  // 5xx server errors
  }
};


