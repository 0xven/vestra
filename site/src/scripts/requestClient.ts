// DOM-free sender for the request forms. One request at a time: a second call
// while one is in flight resolves to "busy" without touching the network.
import type { FieldErrors } from "../../server/core/validation";

export const ENDPOINT = "/api/request";
export const NETWORK_ERROR = "We could not reach the server. Check your connection and try again.";
export const GENERIC_ERROR = "We could not send your request. Please try again in a few minutes.";

export type SendResult =
  | { status: "sent" }
  | { status: "busy" }
  | { status: "error"; error: string; fields: FieldErrors };

export function createSender(fetchFn: typeof fetch = (...args) => fetch(...args)) {
  let pending = false;
  return {
    get pending() {
      return pending;
    },
    async send(payload: unknown): Promise<SendResult> {
      if (pending) return { status: "busy" };
      pending = true;
      try {
        const response = await fetchFn(ENDPOINT, {
          method: "POST",
          headers: { "Content-Type": "application/json", Accept: "application/json" },
          body: JSON.stringify(payload),
        });
        let data: { ok?: boolean; error?: string; fields?: FieldErrors } = {};
        try {
          data = (await response.json()) as typeof data;
        } catch {
          data = {};
        }
        if (response.ok && data.ok) return { status: "sent" };
        return { status: "error", error: data.error || GENERIC_ERROR, fields: data.fields ?? {} };
      } catch {
        return { status: "error", error: NETWORK_ERROR, fields: {} };
      } finally {
        pending = false;
      }
    },
  };
}
