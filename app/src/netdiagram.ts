// 구성도 data: loaded once, kept in memory, saved (the whole drawing) shortly after every change.
// The first time, the old 스위치 list (saved console devices) becomes blocks of the drawing.
import { api, errText, type DiagNode, type Diagram, type Overview } from "./api";
import { toast } from "./util";

let cache: Diagram | null = null;
let timer: number | undefined;
let pending = false;

export const newId = () => crypto.randomUUID().replace(/-/g, "").slice(0, 16);

export async function loadDiagram(ov: Overview): Promise<Diagram> {
  if (cache) return cache;
  let d = await api.diagramGet();
  if (!d.migrated) {
    const nodes: DiagNode[] = [...d.nodes];
    (ov.consoles ?? []).forEach((c, i) => {
      nodes.push({ id: newId(), kind: "switch", x: 60 + (i % 5) * 170, y: 60 + Math.floor(i / 5) * 130, w: 0, h: 0, name: c.name, ip: "", model: "", location: "", note: c.note, port: c.port, baud: c.baud, sync_location: false });
    });
    d = await api.diagramSave({ ...d, nodes, migrated: true });
  }
  cache = d;
  return d;
}

/** The drawing in memory (after `loadDiagram`). */
export const diagram = (): Diagram => cache ?? { nodes: [], links: [], migrated: true };

/** Save soon (a drag fires many changes); `flushDiagram` saves at once. */
export function changed() {
  pending = true;
  window.clearTimeout(timer);
  timer = window.setTimeout(() => void flushDiagram(), 400);
}

export async function flushDiagram() {
  window.clearTimeout(timer);
  if (!pending || !cache) return;
  pending = false;
  try { await api.diagramSave(cache); } catch (e) { toast(errText(e), "err"); pending = true; }
}

/** Forget the drawing (the vault is locking). */
export function forgetDiagram() {
  window.clearTimeout(timer);
  cache = null;
  pending = false;
}
