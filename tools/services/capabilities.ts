// Generated from src/caps.rs by `just codegen`. Don't edit: `just check` fails when this file is stale.
import { Host, type HostError } from "@learyhq/sdk"

export const Projects = {
  /** The owner's projects. NotFound: the host doesn't know the owner. */
  list: (owner: string) =>
    Host.call<readonly string[], HostError<"InvalidArgument"> | HostError<"NotFound">>("projects.list", owner),
  /** Deletes one project. NotFound: the owner or the project doesn't exist. */
  delete: (owner: string, name: string) =>
    Host.call<{ readonly deleted: string; readonly owner: string }, HostError<"InvalidArgument"> | HostError<"NotFound">>("projects.delete", owner, name),
}
