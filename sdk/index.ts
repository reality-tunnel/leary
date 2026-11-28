/**
 * @learyhq/sdk — an Effect-flavoured authoring API for tools that run inside psychoscript.
 *
 * It borrows Effect's shapes (generator-based `Effect.gen`, `yield*`, typed failures with `Data.TaggedError`,
 * `Schema.Struct`) so code reads like Effect and stays easy to verify, but it is built only from what the
 * psychoscript VM supports: classes, generators, plain objects. No `Symbol.for`, `#private`, timers, Proxy or Reflect.
 *
 * The one rule that keeps suspend/resume safe: every side effect is an Effect that the driver performs one at a
 * time. A tool never holds a promise, so nothing is in flight when the run suspends for an elicitation, and nothing
 * that already ran is ever run again on resume.
 */

// ---------------------------------------------------------------------------------------------------------------------
// Effect

/** A description of work: performing it yields an `A`, or fails with an `E`. Run it with `yield*`. */
export interface Effect<A, E = never> {
  readonly _op: "Call" | "Elicit" | "Fail" | "Gen" | "Succeed"
  /** Phantom fields, for type inference only. */
  readonly _A?: () => A
  readonly _E?: () => E
  [Symbol.iterator](): Generator<Effect<unknown, E>, A, unknown>
}

/** The failure type of whatever a generator yields. */
export type ErrorOf<Y> = Y extends Effect<unknown, infer E> ? E : never

abstract class Op<A, E> implements Effect<A, E> {
  abstract readonly _op: "Call" | "Elicit" | "Fail" | "Succeed"
  *[Symbol.iterator](): Generator<Effect<unknown, E>, A, unknown> {
    return (yield this) as A
  }
}

class CallOp<A, E> extends Op<A, E> {
  readonly _op = "Call" as const
  constructor(
    readonly path: string,
    readonly args: readonly unknown[],
  ) {
    super()
  }
}

class ElicitOp<A> extends Op<A, never> {
  readonly _op = "Elicit" as const
  constructor(readonly request: ElicitRequest) {
    super()
  }
}

class SucceedOp<A> extends Op<A, never> {
  readonly _op = "Succeed" as const
  constructor(readonly value: A) {
    super()
  }
}

class FailOp<E> extends Op<never, E> {
  readonly _op = "Fail" as const
  constructor(readonly error: E) {
    super()
  }
}

class GenOp<A, E> implements Effect<A, E> {
  readonly _op = "Gen" as const
  constructor(private readonly body: () => Generator<Effect<unknown, E>, A, unknown>) {}
  [Symbol.iterator](): Generator<Effect<unknown, E>, A, unknown> {
    return this.body()
  }
}

export const Effect = {
  /** Sequence effects with `yield*`, like Effect.gen. */
  gen<Y extends Effect<unknown, unknown>, A>(body: () => Generator<Y, A, unknown>): Effect<A, ErrorOf<Y>> {
    return new GenOp(body as () => Generator<Effect<unknown, ErrorOf<Y>>, A, unknown>)
  },
  succeed<A>(value: A): Effect<A> {
    return new SucceedOp(value)
  },
  /** Fail with a typed error. A `Data.TaggedError` can also be failed with directly: `yield* new MyError({...})`. */
  fail<E>(error: E): Effect<never, E> {
    return new FailOp(error)
  },
}

// ---------------------------------------------------------------------------------------------------------------------
// Typed errors

/** An error that is also an Effect failing with itself, so `return yield* new NotFound({ id })` ends the tool. */
export interface YieldableError extends Error, Effect<never, YieldableError> {
  readonly _tag: string
}

type TaggedErrorClass<Tag extends string> = new <Fields extends Record<string, unknown> = Record<never, never>>(
  fields: Fields,
) => YieldableError & { readonly _tag: Tag } & Readonly<Fields> & Effect<never, { readonly _tag: Tag } & Readonly<Fields>>

export const Data = {
  /** `class NotFound extends Data.TaggedError("NotFound")<{ id: string }> {}` */
  TaggedError<Tag extends string>(tag: Tag): TaggedErrorClass<Tag> {
    class Tagged extends Error {
      readonly _op = "Fail" as const
      readonly _tag: Tag = tag
      constructor(fields: Record<string, unknown>) {
        super(typeof fields["message"] === "string" ? fields["message"] : tag)
        this.name = tag
        for (const key of Object.keys(fields)) (this as Record<string, unknown>)[key] = fields[key]
      }
      *[Symbol.iterator](): Generator<unknown, never, unknown> {
        yield this
        throw new Error("unreachable: a failed effect never resumes")
      }
    }
    return Tagged as unknown as TaggedErrorClass<Tag>
  },
}

// ---------------------------------------------------------------------------------------------------------------------
// Schema: a typed JSON Schema builder. The server validates tool input and elicitation answers against these.

export type JsonSchema = Readonly<Record<string, unknown>>

export interface Schema<T> {
  readonly json: JsonSchema
  readonly Type?: T
  readonly optional?: boolean
  annotations(a: { readonly title?: string; readonly description?: string; readonly default?: T }): Schema<T>
}

const schema = <T>(json: JsonSchema, optional = false): Schema<T> => ({
  json,
  optional,
  annotations: (a) => schema<T>({ ...json, ...a }, optional),
})

type Fields = Readonly<Record<string, Schema<unknown>>>
type TypeOf<S> = S extends Schema<infer T> ? T : never
type OptionalKeys<F extends Fields> = { [K in keyof F]: F[K] extends { readonly optional: true } ? K : never }[keyof F]
export type StructType<F extends Fields> = { readonly [K in Exclude<keyof F, OptionalKeys<F>>]: TypeOf<F[K]> } & {
  readonly [K in OptionalKeys<F>]?: TypeOf<F[K]>
}

export const Schema = {
  String: schema<string>({ type: "string" }),
  Number: schema<number>({ type: "number" }),
  Integer: schema<number>({ type: "integer" }),
  Boolean: schema<boolean>({ type: "boolean" }),
  Literal<const L extends readonly string[]>(...values: L): Schema<L[number]> {
    return schema<L[number]>({ type: "string", enum: values })
  },
  optional<T>(s: Schema<T>): Schema<T> & { readonly optional: true } {
    return schema<T>(s.json, true) as Schema<T> & { readonly optional: true }
  },
  Struct<F extends Fields>(fields: F): Schema<StructType<F>> {
    const properties: Record<string, JsonSchema> = {}
    const required: string[] = []
    for (const key of Object.keys(fields)) {
      const field = fields[key]!
      properties[key] = field.json
      if (!field.optional) required.push(key)
    }
    return schema<StructType<F>>({ type: "object", properties, required, additionalProperties: false })
  },
}

// ---------------------------------------------------------------------------------------------------------------------
// Host capabilities and elicitation

/** Call a capability the server provides. Prefer the typed wrappers in a service module over calling this directly. */
export const Host = {
  call<A, E = never>(path: string, ...args: readonly unknown[]): Effect<A, E> {
    return new CallOp<A, E>(path, args)
  },
}

export interface ElicitRequest {
  readonly message: string
  readonly requestedSchema: JsonSchema
}

export type ElicitResult<T> =
  | { readonly action: "accept"; readonly content: T }
  | { readonly action: "decline" }
  | { readonly action: "cancel" }

export const Elicit = {
  /** Ask the user to fill in a flat form. The tool pauses here; the server resumes it with the answer. */
  form<F extends Fields>(message: string, fields: F): Effect<ElicitResult<StructType<F>>> {
    return new ElicitOp<ElicitResult<StructType<F>>>({ message, requestedSchema: Schema.Struct(fields).json })
  },
  /** Ask a yes/no question. Declining or cancelling counts as no. */
  confirm(message: string): Effect<boolean> {
    return Effect.gen(function* () {
      const answer = yield* Elicit.form(message, { confirm: Schema.Boolean.annotations({ title: "Confirm" }) })
      return answer.action === "accept" && answer.content.confirm
    })
  },
}

// ---------------------------------------------------------------------------------------------------------------------
// Tool definition and the driver

export interface ToolSpec<I, Y extends Effect<unknown, unknown>, O> {
  readonly name: string
  readonly description: string
  readonly input: Schema<I>
  run(input: I): Generator<Y, O, unknown>
}

export interface Tool<I, E, O> {
  readonly __describe: () => { name: string; description: string; inputSchema: JsonSchema }
  readonly __run: (input: unknown) => Promise<Exit>
  /** Phantom, for documentation and tests: the tool's input, typed failures and output. */
  readonly _types?: { readonly input: I; readonly error: E; readonly output: O }
}

export type Exit =
  | { readonly _tag: "Success"; readonly value: unknown }
  | { readonly _tag: "Failure"; readonly error: { readonly _tag: string; readonly message: string } }

export function defineTool<I, Y extends Effect<unknown, unknown>, O>(spec: ToolSpec<I, Y, O>): Tool<I, ErrorOf<Y>, O> {
  return {
    __describe: () => ({ name: spec.name, description: spec.description, inputSchema: spec.input.json }),
    __run: (input) => drive(spec.run(input as I) as Generator<unknown, unknown, unknown>),
  }
}

// Provided by the Rust host. Tools must not reference these (the build's lint rejects it).
declare function __leary_call(path: string, args: readonly unknown[]): Promise<unknown>
declare function __leary_elicit(request: ElicitRequest): Promise<unknown>

type Op_ = CallOp<unknown, unknown> | ElicitOp<unknown> | SucceedOp<unknown> | FailOp<unknown> | Tagged
type Tagged = YieldableError & { readonly _op: "Fail" }
type Input = { readonly ok: true; readonly value: unknown } | { readonly ok: false; readonly error: unknown }

/** Performs a tool's effects strictly one at a time. Never two host calls in flight, so suspending is always safe. */
async function drive(gen: Generator<unknown, unknown, unknown>): Promise<Exit> {
  let input: Input = { ok: true, value: undefined }
  for (;;) {
    const step = input.ok ? gen.next(input.value) : gen.throw(input.error)
    if (step.done) return { _tag: "Success", value: step.value }
    const op = step.value as Op_ | null | undefined
    switch (op?._op) {
      case "Call":
        try {
          input = { ok: true, value: await __leary_call(op.path, op.args) }
        } catch (error) {
          input = { ok: false, error }
        }
        break
      case "Elicit":
        input = { ok: true, value: await __leary_elicit(op.request) }
        break
      case "Succeed":
        input = { ok: true, value: op.value }
        break
      case "Fail":
        return { _tag: "Failure", error: toFailure("_tag" in op ? op : op.error) }
      default:
        input = { ok: false, error: new TypeError("A tool yielded something that isn't an Effect: use `yield*`.") }
    }
  }
}

function toFailure(error: unknown): { _tag: string; message: string } {
  if (typeof error === "object" && error !== null) {
    const e = error as Record<string, unknown>
    const out: Record<string, unknown> = {}
    for (const key of Object.keys(e)) if (key !== "_op") out[key] = e[key]
    return {
      ...out,
      _tag: typeof e["_tag"] === "string" ? e["_tag"] : "Error",
      message: typeof e["message"] === "string" ? e["message"] : String(error),
    }
  }
  return { _tag: "Error", message: String(error) }
}
