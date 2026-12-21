// The Linux that the 🔀 스위치 → 리눅스 랩 runs in. ESS makes it by itself and keeps it apart from the 🐧 리눅스 sandboxes:
// it is found by this name, left out of that list, and managed (made / deleted) only from the lab page.
export const LAB_BOX = "🔀 스위치 랩";

/** Which online distribution to use for it: a light, plain one that has Docker in its own package list. */
export function pickLabDistro(list: { name: string; friendly: string }[]): string {
  const by = (re: RegExp) => list.find((d) => re.test(d.name));
  return (by(/^debian$/i) ?? by(/^ubuntu-\d+\.\d+$/i) ?? by(/^ubuntu$/i) ?? by(/^ubuntu/i))?.name ?? "";
}
