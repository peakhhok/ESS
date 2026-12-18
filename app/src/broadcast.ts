// 동시 입력: what you type in one terminal is typed into the other chosen sessions too.
// This file holds the picker (which connected sessions take part) and the small rules; the wiring into the
// terminals (mirroring, borders, banner) lives in workspace.ts.

import { h, modal } from "./util";
import { t } from "./i18n";

export interface BcastTarget {
  id: string;
  name: string;
  address: string;
  tags: string[];
  /** "세션 N" or the name the user gave it. */
  session: string;
  /** The window the session is in (멀티): empty for this window. */
  win?: string;
}

/** Tags that mean "careful: this is a live server". */
export const isProdTag = (tag: string) => /^(prod|production|live|운영|프로덕션)$/i.test(tag.trim());
export const hasProd = (tags: string[]) => tags.some(isProdTag);

export type PickResult = { kind: "start"; ids: string[] } | { kind: "off" } | null;

/** Pick the sessions that share input. `current` = already chosen (when the mode is on). */
export async function pickTargets(all: BcastTarget[], current: ReadonlySet<string>, on: boolean): Promise<PickResult> {
  const chosen = new Set<string>(on ? [...current].filter((id) => all.some((a) => a.id === id)) : []);
  const err = h("div", { class: "callout bad hidden" });
  const list = h("div", { class: "bc-list" });
  const count = h("span", { class: "muted" });
  const boxes = new Map<string, HTMLInputElement>();

  const sync = () => {
    for (const [id, b] of boxes) b.checked = chosen.has(id);
    count.textContent = t("{0}개 선택", chosen.size);
    err.classList.add("hidden");
  };
  const toggle = (id: string, v: boolean) => { if (v) chosen.add(id); else chosen.delete(id); sync(); };

  for (const a of all) {
    const box = h("input", { type: "checkbox", onchange: () => toggle(a.id, box.checked) });
    boxes.set(a.id, box);
    list.append(h("label", { class: "bc-row" }, box,
      h("span", { class: "bc-name" }, a.name),
      h("span", { class: "muted mono bc-addr" }, a.address),
      h("span", { class: "muted" }, a.session),
      ...a.tags.map((tg) => h("span", { class: `tag ${isProdTag(tg) ? "prod" : ""}` }, tg))));
  }

  const tagSet = [...new Set(all.flatMap((a) => a.tags))].sort((x, y) => x.localeCompare(y));
  const quick = h("div", { class: "bc-quick" },
    h("button", { class: "btn small", type: "button", onclick: () => { all.forEach((a) => chosen.add(a.id)); sync(); } }, t("모두 선택")),
    h("button", { class: "btn small ghost", type: "button", onclick: () => { chosen.clear(); sync(); } }, t("선택 해제")),
    ...(tagSet.length ? [h("span", { class: "muted" }, t("태그로 선택:"))] : []),
    ...tagSet.map((tg) => h("button", { class: `btn small ghost ${isProdTag(tg) ? "prod" : ""}`, type: "button", title: t("이 태그가 붙은 세션을 선택에 더합니다"),
      onclick: () => { all.filter((a) => a.tags.includes(tg)).forEach((a) => chosen.add(a.id)); sync(); } }, tg)));

  const body = h("div", { class: "bc" },
    h("div", { class: "callout" }, t("선택한 세션 모두에 내가 치는 글자가 그대로 입력됩니다. 지금 연결되어 있는 세션만 보입니다.")),
    quick, list, count, err);
  sync();

  let result: PickResult = null;
  const actions: { label: string; kind: "ghost" | "primary" | "danger"; run?: () => boolean | void }[] = [{ label: t("취소"), kind: "ghost" }];
  if (on) actions.push({ label: t("동시 입력 끄기"), kind: "danger", run: () => { result = { kind: "off" }; } });
  actions.push({
    label: on ? t("적용") : t("시작"), kind: "primary",
    run: () => {
      if (chosen.size < 2) { err.textContent = t("세션을 2개 이상 고르세요"); err.classList.remove("hidden"); return false; }
      result = { kind: "start", ids: all.filter((a) => chosen.has(a.id)).map((a) => a.id) };
    },
  });
  await modal(t("동시 입력"), body, actions, { wide: true });
  return result;
}
