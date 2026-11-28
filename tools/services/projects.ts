import { Host } from "@learyhq/sdk"

/** Typed wrappers over the `projects.*` capabilities the Rust server provides (src/caps.rs). */
export const Projects = {
  list: (owner: string) => Host.call<readonly string[]>("projects.list", owner),
  remove: (owner: string, name: string) => Host.call<{ readonly deleted: string; readonly owner: string }>("projects.delete", owner, name),
}
