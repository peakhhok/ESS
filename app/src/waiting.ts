import { h } from "./util";

/** Something is being read from a server: a turning ring in the middle of the space, with what it is doing. */
export const waiting = (msg: string) => h("div", { class: "muted wait-center" }, h("div", { class: "wait-ring", "aria-hidden": "true" }), h("div", {}, msg));
