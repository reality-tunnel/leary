/**
 * Types for workflow scripts running inside Leary's Psychoscript sandbox.
 *
 * Operations on `LearyGuestContext` must be awaited sequentially; invoking a second
 * operation while an earlier one is still pending rejects with an error.
 */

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

export interface LearyGuestContext {
  call<TResult = unknown>(capability: string, args?: Record<string, unknown>): Promise<TResult>;
  elicit<TContent = Record<string, unknown>>(
    message: string,
    requestedSchema: Record<string, unknown>,
  ): Promise<ElicitResult<TContent>>;
  waitEvent<TData = Record<string, unknown>>(
    eventName: string,
    filter?: Record<string, unknown>,
  ): Promise<EventOccurrence<TData>>;
  emitEvent(
    eventName: string,
    payload: Record<string, unknown>,
  ): Promise<EmittedEventReceipt>;
}
