// Which product this is (decided by the build, see docs/EDITIONS.md):
//   personal = the SSH key vault and server toolkit,
//   host     = personal + the organization's administration,
//   member   = the organization client (no personal vault).
import { api } from "./api";

export type Edition = "personal" | "host" | "member";

export let edition: Edition = "personal";

export async function loadEdition(): Promise<Edition> {
  try {
    const e = await api.edition();
    edition = e === "host" || e === "member" ? e : "personal";
  } catch { edition = "personal"; }
  return edition;
}
