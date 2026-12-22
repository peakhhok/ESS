// How the terminals look: colour themes, font, cursor — and the colour that marks a server (a prod server
// is red unless the user chose otherwise). The values live in the vault's settings (and in the server entry).

import type { ITheme } from "@xterm/xterm";
import type { Server, Settings } from "./api";
import { hasProd } from "./broadcast";
import { appTheme } from "./theme";
import { t } from "./i18n";

export const FONT_DEFAULT = 'Consolas, "Cascadia Mono", ui-monospace, monospace';

/** Monospace fonts worth offering (the first, empty, is "automatic"). Only the ones installed on this PC are listed. */
export const FONT_CHOICES = [
  "", "Consolas", "Cascadia Mono", "Cascadia Code", "D2Coding", "NanumGothicCoding", "JetBrains Mono", "Fira Code", "Source Code Pro",
  "IBM Plex Mono", "Roboto Mono", "Hack", "Inconsolata", "Ubuntu Mono", "Noto Sans Mono", "DejaVu Sans Mono", "Liberation Mono",
  "Lucida Console", "Courier New", "Menlo", "Monaco", "SF Mono",
];

/** Is a font of this name installed? (Drawn text is wider or narrower than the fallback's when it is.) */
export function fontInstalled(name: string): boolean {
  try {
    const c = document.createElement("canvas").getContext("2d");
    if (!c) return true;
    const probe = "mmmmmmmmmmlli0O@WwQg한글";
    const w = (font: string) => { c.font = `72px ${font}`; return c.measureText(probe).width; };
    return ["monospace", "serif", "sans-serif"].some((base) => w(`"${name}", ${base}`) !== w(base));
  } catch { return true; }
}

const ansi = (c: string[]): Partial<ITheme> => ({
  black: c[0], red: c[1], green: c[2], yellow: c[3], blue: c[4], magenta: c[5], cyan: c[6], white: c[7],
  brightBlack: c[8], brightRed: c[9], brightGreen: c[10], brightYellow: c[11], brightBlue: c[12], brightMagenta: c[13], brightCyan: c[14], brightWhite: c[15],
});

/** id → theme. The labels are looked up with `themeLabel` (so they follow the language). */
export const THEMES: Record<string, ITheme> = {
  dark: { background: "#0a0e1a", foreground: "#e5e9f2", cursor: "#34d399", selectionBackground: "#2b3a5c" },
  light: {
    background: "#fbfbf9", foreground: "#1f2933", cursor: "#0f766e", cursorAccent: "#fbfbf9", selectionBackground: "#bcd5f5",
    ...ansi(["#1f2933", "#b91c1c", "#15803d", "#a16207", "#1d4ed8", "#7e22ce", "#0e7490", "#9aa5b1", "#52606d", "#dc2626", "#16a34a", "#ca8a04", "#2563eb", "#9333ea", "#0891b2", "#52606d"]),
  },
  solarized: {
    background: "#002b36", foreground: "#93a1a1", cursor: "#93a1a1", cursorAccent: "#002b36", selectionBackground: "#134b57",
    ...ansi(["#073642", "#dc322f", "#859900", "#b58900", "#268bd2", "#d33682", "#2aa198", "#eee8d5", "#586e75", "#cb4b16", "#586e75", "#657b83", "#839496", "#6c71c4", "#93a1a1", "#fdf6e3"]),
  },
  contrast: {
    background: "#000000", foreground: "#ffffff", cursor: "#ffff00", cursorAccent: "#000000", selectionBackground: "#3a5fcd",
    ...ansi(["#000000", "#ff5555", "#55ff55", "#ffff55", "#6c9bff", "#ff79ff", "#55ffff", "#e5e5e5", "#7f7f7f", "#ff8888", "#88ff88", "#ffff88", "#9dbaff", "#ffa8ff", "#88ffff", "#ffffff"]),
  },
  dracula: {
    background: "#282a36", foreground: "#f8f8f2", cursor: "#f8f8f2", cursorAccent: "#282a36", selectionBackground: "#44475a",
    ...ansi(["#21222c", "#ff5555", "#50fa7b", "#f1fa8c", "#bd93f9", "#ff79c6", "#8be9fd", "#f8f8f2", "#6272a4", "#ff6e6e", "#69ff94", "#ffffa5", "#d6acff", "#ff92df", "#a4ffff", "#ffffff"]),
  },
};

export function themeLabel(id: string): string {
  switch (id) {
    case "light": return t("밝게");
    case "solarized": return t("Solarized 어둡게");
    case "contrast": return t("고대비 (검정·흰색)");
    case "dracula": return t("Dracula");
    default: return t("기본 (화면 색을 따름)");
  }
}

export const CURSORS: [string, () => string][] = [["block", () => t("블록 ▮")], ["bar", () => t("세로 막대 ▏")], ["underline", () => t("밑줄 ▁")]];

export interface Look {
  fontFamily: string;
  fontSize: number;
  theme: ITheme;
  cursorStyle: "block" | "bar" | "underline";
  scrollback: number;
}

/** The chosen terminal colours. The default one goes with the colour of the screen. */
function terminalTheme(id: string | undefined): ITheme {
  const chosen = THEMES[id ?? "dark"] ?? THEMES.dark;
  if (chosen !== THEMES.dark) return chosen;
  const app = appTheme();
  if (app === "white") return THEMES.light;
  return app === "black" ? { ...chosen, background: "#000000", selectionBackground: "#33353b" } : chosen;
}

/** What the terminals should look like for these settings. */
export function lookOf(s: Pick<Settings, "term_font_size" | "term_font" | "term_theme" | "term_cursor" | "term_scrollback"> | undefined): Look {
  const font = (s?.term_font ?? "").trim();
  const cursor = s?.term_cursor;
  return {
    fontFamily: font ? `${font}, ${FONT_DEFAULT}` : FONT_DEFAULT,
    fontSize: s?.term_font_size ?? 14,
    theme: terminalTheme(s?.term_theme),
    cursorStyle: cursor === "bar" || cursor === "underline" ? cursor : "block",
    scrollback: s?.term_scrollback ?? 20000,
  };
}

/** The colours a server can be marked with (id → colour). */
export const SERVER_COLORS: Record<string, string> = {
  red: "#ef4444", orange: "#f97316", yellow: "#eab308", green: "#22c55e", blue: "#3b82f6", purple: "#a855f7",
};

export function colorLabel(id: string): string {
  switch (id) {
    case "red": return t("빨강");
    case "orange": return t("주황");
    case "yellow": return t("노랑");
    case "green": return t("초록");
    case "blue": return t("파랑");
    case "purple": return t("보라");
    default: return id;
  }
}

/** The colour marking a server: its own choice, else red when it is tagged prod, else none. */
export function serverColor(s: Pick<Server, "color" | "tags">): string | null {
  const c = s.color ?? "";
  if (c === "none") return null;
  if (c && SERVER_COLORS[c]) return SERVER_COLORS[c];
  return hasProd(s.tags ?? []) ? SERVER_COLORS.red : null;
}
