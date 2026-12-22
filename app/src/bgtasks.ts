// Long jobs (installing updates, building a sandbox, reading vulnerabilities, a security check …) go on running
// when the user opens another page. This list lets the left menu show a thin progress bar under the page the job
// belongs to, so it can be followed from anywhere. A job registers itself with `bgStart`, reports `bgSet`
// (0–100, or null when its length is not known) and ends with `bgEnd`; `bgRun` does all three around a promise.

import { t } from "./i18n";

export interface BgTask { id: string; view: string; label: string; pct: number | null; /** also write the label under the bar (a job the user is waiting for) */ show?: boolean }

const tasks = new Map<string, BgTask>();

function changed() { window.dispatchEvent(new CustomEvent("ess-bg")); }

export function bgStart(id: string, view: string, label: string, pct: number | null = null, show = false) {
  tasks.set(id, { id, view, label, pct, show });
  changed();
}

export function bgSet(id: string, pct: number | null, label?: string) {
  const x = tasks.get(id);
  if (!x) return;
  const p = pct === null ? null : Math.max(0, Math.min(100, pct));
  if (x.pct === p && (label === undefined || label === x.label)) return;
  x.pct = p;
  if (label !== undefined) x.label = label;
  changed();
}

export function bgEnd(id: string) {
  if (tasks.delete(id)) changed();
}

/** Run `p` as a background job: the bar shows while it runs and goes away when it ends (either way). */
export async function bgRun<T>(id: string, view: string, label: string, p: Promise<T>): Promise<T> {
  bgStart(id, view, label);
  try { return await p; } finally { bgEnd(id); }
}

export function bgActive(): BgTask[] { return [...tasks.values()]; }

/** One summary for a page: the label(s), and the progress when every job there knows it (else `null` = "working"). */
export function bgSummary(list: BgTask[]): { label: string; pct: number | null } {
  const known = list.every((x) => x.pct !== null);
  return {
    label: list.map((x) => x.label).join(" · ") || t("진행 중"),
    pct: known && list.length ? list.reduce((a, x) => a + (x.pct ?? 0), 0) / list.length : null,
  };
}
