import { Data, Effect, Elicit, Schema, defineTool } from "@learyhq/sdk"
import { Projects } from "./services/capabilities.ts"

class NoProjects extends Data.TaggedError("NoProjects")<{ owner: string }> {}
class Cancelled extends Data.TaggedError("Cancelled")<{ step: "pick" | "confirm" }> {}
class NotDeleted extends Data.TaggedError("NotDeleted")<{ project: string; reason: string }> {}

export default defineTool({
  name: "delete_project",
  description: "Delete one of an owner's projects. Asks the user which project, then asks them to confirm.",
  input: Schema.Struct({
    owner: Schema.String.annotations({ description: "Who owns the projects" }),
  }),
  *run({ owner }) {
    // An owner the host doesn't know has no projects.
    const projects = yield* Effect.catchTag(Projects.list(owner), "NotFound", () =>
      Effect.succeed<readonly string[]>([]),
    )
    if (projects.length === 0) return yield* new NoProjects({ owner })

    // The run pauses here and resumes, possibly on another server instance, with the user's answer.
    const pick = yield* Elicit.form(`Which of ${owner}'s projects should be deleted?`, {
      project: Schema.Literal(...projects).annotations({ title: "Project" }),
    })
    if (pick.action !== "accept") return yield* new Cancelled({ step: "pick" })
    const project = pick.content.project

    const sure = yield* Elicit.confirm(`Permanently delete "${project}"? This can't be undone.`)
    if (!sure) return yield* new Cancelled({ step: "confirm" })

    // The only mutation comes after the last elicitation. It can still fail: another call may have deleted the
    // project while the user was deciding.
    const deleted = yield* Effect.either(Projects.delete(owner, project))
    if (deleted._tag === "Left") return yield* new NotDeleted({ project, reason: deleted.left._tag })
    return deleted.right
  },
})
