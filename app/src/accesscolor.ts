// The three permission colours of file listings: what the login account may do with an entry.
import { t } from "./i18n";
import { h } from "./util";

export function accessLegend(): HTMLElement {
  return h("span", { class: "acc-legend small" },
    h("span", {}, t("● 읽기·쓰기")), h("span", { class: "acc-read" }, t("● 읽기 전용")), h("span", { class: "acc-none" }, t("● 접근 불가")));
}
