/**
 * Types for workflow scripts running inside Leary's Psychoscript sandbox.
 *
 * Operations on a `Guest` must be awaited sequentially; invoking a second
 * operation while an earlier one is still pending rejects with an error.
 */

/** A JSON Schema literal; pass it through a `const` type parameter so `Infer` sees its shape. */
export type Schema = { readonly [keyword: string]: unknown };

type Simplify<T> = { [K in keyof T]: T[K] } & {};

type InferObject<P, R> = Simplify<
  { -readonly [K in keyof P as K extends R ? K : never]: Infer<P[K]> } & {
    -readonly [K in keyof P as K extends R ? never : K]?: Infer<P[K]>;
  }
>;

/** Static type of a JSON Schema literal; schemas it cannot read statically infer as `unknown`. */
export type Infer<S> = S extends { readonly const: infer C }
  ? C
  : S extends { readonly enum: readonly (infer E)[] }
    ? E
    : S extends { readonly oneOf: readonly (infer O)[] }
      ? O extends { readonly const: infer C }
        ? C
        : Infer<O>
      : S extends { readonly type: "string" }
        ? string
        : S extends { readonly type: "number" | "integer" }
          ? number
          : S extends { readonly type: "boolean" }
            ? boolean
            : S extends { readonly type: "null" }
              ? null
              : S extends { readonly type: "array"; readonly items: infer I }
                ? Infer<I>[]
                : S extends { readonly type: "object"; readonly properties: infer P }
                  ? InferObject<
                      P,
                      S extends { readonly required: infer Req extends readonly string[] }
                        ? number extends Req["length"]
                          ? never
                          : string extends Req[number]
                            ? never
                            : Req[number]
                        : never
                    >
                  : unknown;

/** What a value looks like after a JSON round-trip through the host boundary. */
export type Jsonify<T> = T extends string | number | boolean | null
  ? T
  : T extends { toJSON(): infer J }
    ? Jsonify<J>
    : T extends readonly (infer U)[]
      ? Jsonify<U>[]
      : T extends (...args: never[]) => unknown
        ? never
        : T extends object
          ? { [K in keyof T]: Jsonify<T[K]> }
          : unknown;

export type ElicitResult<T = Record<string, unknown>> =
  | { action: "accept"; content: T }
  | { action: "decline" }
  | { action: "cancel" };

export interface EventOccurrence<T = Record<string, unknown>> {
  eventId: string;
  name: string;
  timestamp: string;
  data: T;
}

export interface EmittedEventReceipt {
  eventId: string;
  cursor: string;
}

/** Structural view of a `capability(...)` definition, as seen from workflows. */
export interface GuestCapability {
  readonly input?: unknown;
  readonly workflowCallable?: boolean;
  readonly handler: (args: never, ctx: never) => unknown;
}

export type EventDeliveryMode = "poll" | "push" | "webhook";

export interface EventDefinition {
  readonly title?: string;
  readonly description?: string;
  /** Supported delivery modes advertised by `events/list` (default: `["poll"]`). */
  readonly delivery?: readonly EventDeliveryMode[];
  readonly payload?: Schema;
  /**
   * Payload properties usable in event subscription arguments and `waitEvent` filters (default: all
   * properties not restricted by `payloadFieldLabels`; `events/poll` and `events/stream` omit fields
   * whose label disallows tool return and `waitEvent` omits fields with `controlFlow: "deny"`).
   */
  readonly filterable?: readonly string[];
  /** Dot/wildcard field paths on incoming event payloads to label (e.g. `{ actorEmail: ["pii"] }`). */
  readonly payloadFieldLabels?: Readonly<Record<string, readonly string[]>>;
  /**
   * Labels allowed to flow into emitted events of this type; each non-globally-allowed label must
   * have a matching `payloadFieldLabels` rule and may only be emitted into those labeled paths.
   */
  readonly acceptsLabels?: readonly string[];
}

/** Declares a server's events; the literal payload schemas type `waitEvent`/`emitEvent`/`ingestEvent`. */
export function defineEvents<const E extends Record<string, EventDefinition>>(events: E): E {
  return events;
}

/** Structural view of a `defineEvents(...)` entry, as seen from workflows. */
export interface GuestEvent {
  readonly payload?: unknown;
  readonly filterable?: readonly string[];
}

type CallableNames<C> = {
  [K in keyof C]: C[K] extends { readonly workflowCallable: false } ? never : K;
}[keyof C] &
  string;

type CapabilityArgs<D> = D extends { readonly input: infer S } ? Infer<S> : unknown;
type CapabilityResult<D> = D extends { readonly handler: (...args: never[]) => infer R }
  ? Jsonify<Awaited<R>>
  : unknown;
type EventPayload<D> = D extends { readonly payload: infer S } ? Infer<S> : Record<string, unknown>;
type EventFilter<D> = D extends { readonly filterable: readonly (infer F)[] }
  ? string extends F
    ? Partial<EventPayload<D>>
    : [Extract<F, keyof EventPayload<D>>] extends [never]
      ? Record<string, never>
      : Partial<Pick<EventPayload<D>, Extract<F, keyof EventPayload<D>>>>
  : Partial<EventPayload<D>>;

/**
 * The `leary` context handed to a workflow. `C` is the server's capability map and `E` its event map,
 * so `call`, `elicit`, `waitEvent`, and `emitEvent` are checked against the real definitions.
 */
export interface Guest<C = Record<string, GuestCapability>, E = Record<string, GuestEvent>> {
  call<K extends CallableNames<C>>(
    capability: K,
    args: CapabilityArgs<C[K]>,
  ): Promise<CapabilityResult<C[K]>>;
  /** Infers the accepted content from a literal schema; pass `elicit<T>(...)` for dynamic schemas. */
  elicit<T = never, const S extends Schema = Schema>(
    message: string,
    requestedSchema: S,
  ): Promise<ElicitResult<[T] extends [never] ? Infer<S> : T>>;
  waitEvent<K extends keyof E & string>(
    eventName: K,
    filter?: EventFilter<E[K]> | null,
  ): Promise<EventOccurrence<EventPayload<E[K]>>>;
  emitEvent<K extends keyof E & string>(
    eventName: K,
    payload: EventPayload<E[K]>,
  ): Promise<EmittedEventReceipt>;
}

/** Untyped guest context, for workflows that do not bind a capability/event map. */
export type LearyGuestContext = Guest;
