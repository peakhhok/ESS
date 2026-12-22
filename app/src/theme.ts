/** The colour of the screen: 남색 (default), 검정 or 밝게. Kept on this PC (like the language), so the lock screen has it too. */
export type AppTheme = "navy" | "black" | "white";

const KEY = "ess-app-theme";
export const APP_THEME_EVENT = "ess-app-theme";

export function appTheme(): AppTheme {
  try {
    const v = localStorage.getItem(KEY);
    return v === "black" || v === "white" ? v : "navy";
  } catch {
    return "navy";
  }
}

export function applyAppTheme(): void {
  const v = appTheme();
  if (v === "navy") delete document.documentElement.dataset.theme;
  else document.documentElement.dataset.theme = v;
  window.dispatchEvent(new Event(APP_THEME_EVENT));
}

export function setAppTheme(v: AppTheme): void {
  try { localStorage.setItem(KEY, v); } catch { /* not kept */ }
  applyAppTheme();
}

// another window of this app changed it
window.addEventListener("storage", (e) => { if (e.key === KEY) applyAppTheme(); });
