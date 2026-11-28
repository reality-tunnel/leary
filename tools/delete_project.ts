import { Data, Elicit, Schema, defineTool } from "@learyhq/sdk"
import { Projects } from "./services/projects.ts"

class NoProjects extends Data.TaggedError("NoProjects")<{ owner: string }> {}
class Cancelled extends Data.TaggedError("Cancelled")<{ step: "pick" | "confirm" }> {}

export default defineTool({
  name: "delete_project",
  description: "Delete one of an owner's projects. Asks the user which project, then asks them to confirm.",
  input: Schema.Struct({
    owner: Schema.String.annotations({ description: "Who owns the projects" }),
  }),
  *run({ owner }) {
    const projects = yield* Projects.list(owner)
    if (projects.length === 0) return yield* new NoProjects({ owner })

    // The run pauses here and resumes, possibly on another server instance, with the user's answer.
    const pick = yield* Elicit.form(`Which of ${owner}'s projects should be deleted?`, {
      project: Schema.Literal(...projects).annotations({ title: "Project" }),
    })
    if (pick.action !== "accept") return yield* new Cancelled({ step: "pick" })

    const sure = yield* Elicit.confirm(`Permanently delete "${pick.content.project}"? This can't be undone.`)
    if (!sure) return yield* new Cancelled({ step: "confirm" })

    // The only mutation comes after the last elicitation.
    return yield* Projects.remove(owner, pick.content.project)
  },
})
