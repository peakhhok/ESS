// The strip under a terminal (the helper) can be made taller or shorter by dragging its top edge. The chosen height is
// shared by every helper strip and remembered on this PC. A double click on the edge goes back to the standard height.

import { t } from "./i18n";

const KEY = "ess.helperHeight";
export const HELPER_MIN = 90;
export const HELPER_STD = 142;

const read = (): number | null => {
  try { const v = Number(localStorage.getItem(KEY)); return Number.isFinite(v) && v >= HELPER_MIN ? v : null; } catch { return null; }
};
const write = (v: number | null) => {
  try { if (v === null) localStorage.removeItem(KEY); else localStorage.setItem(KEY, String(Math.round(v))); } catch { /* the size just is not remembered */ }
};
const apply = (v: number | null) => {
  if (v === null) document.documentElement.style.removeProperty("--helper-h");
  else document.documentElement.style.setProperty("--helper-h", `${Math.round(v)}px`);
};
/** Never taller than most of the window, so the terminal above always keeps a few lines. */
const clamp = (v: number) => Math.max(HELPER_MIN, Math.min(v, Math.round(window.innerHeight * 0.7)));

apply(read());

/** Puts the drag edge on top of a helper strip. `onChange` runs while dragging (to refit the terminal if the layout needs it). */
export function addHelperGrip(strip: HTMLElement, onChange?: () => void): void {
  const grip = document.createElement("div");
  grip.className = "helper-grip";
  grip.title = t("위아래로 끌어 크기를 바꿉니다 (두 번 누르면 처음 크기)");
  strip.prepend(grip);
  grip.addEventListener("pointerdown", (e) => {
    if (e.button !== 0) return;
    e.preventDefault();
    grip.setPointerCapture(e.pointerId);
    const y0 = e.clientY, h0 = strip.getBoundingClientRect().height;
    grip.classList.add("on");
    const move = (ev: PointerEvent) => { apply(clamp(h0 + (y0 - ev.clientY))); onChange?.(); };
    const up = () => {
      grip.classList.remove("on");
      grip.removeEventListener("pointermove", move);
      grip.removeEventListener("pointerup", up);
      grip.removeEventListener("pointercancel", up);
      const v = parseFloat(document.documentElement.style.getPropertyValue("--helper-h"));
      write(Number.isFinite(v) ? v : null);
    };
    grip.addEventListener("pointermove", move);
    grip.addEventListener("pointerup", up);
    grip.addEventListener("pointercancel", up);
  });
  grip.addEventListener("dblclick", () => { apply(null); write(null); onChange?.(); });
}
