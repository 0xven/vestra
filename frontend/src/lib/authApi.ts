/**
 * Login, logout, and SSO discovery. Separate from `appApi.ts` because these
 * calls happen before a session exists, so they cannot assume one.
 */

import { z } from "zod";
import { AppApiError } from "./appApi";

const actorSchema = z.object({
  user_id: z.string().max(80).nullable(),
  name: z.string().max(160),
  role: z.string().min(1).max(40),
  permissions: z.array(z.string()).optional(),
});

const loginResponseSchema = z.object({ actor: actorSchema });
const providersResponseSchema = z.object({
  providers: z.array(z.object({ id: z.string().max(60), label: z.string().max(160) })).max(50),
});
const startResponseSchema = z.object({ redirect_url: z.string().max(2000) });

export type SsoProvider = z.infer<typeof providersResponseSchema>["providers"][number];

async function authRequest<Schema extends z.ZodTypeAny>(
  path: string,
  method: "GET" | "POST",
  schema: Schema,
  body?: unknown,
): Promise<z.infer<Schema>> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";

  let response: Response;
  try {
    response = await fetch(`/api/v1${path}`, {
      method,
      headers,
      cache: "no-store",
      credentials: "include",
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    });
  } catch {
    throw new AppApiError("network_error", "Could not reach the Vestra API. Is the server running?", 0);
  }

  const text = await response.text();
  let payload: unknown = null;
  if (text) {
    try {
      payload = JSON.parse(text);
    } catch {
      throw new AppApiError("invalid_response", "The API returned a response that was not JSON", response.status);
    }
  }

  if (!response.ok) {
    const shape = z
      .object({ error: z.string().optional(), message: z.string().optional(), detail: z.unknown().optional() })
      .safeParse(payload);
    const error = shape.success ? shape.data : {};
    throw new AppApiError(
      error.error ?? "request_failed",
      error.message ?? `Request failed with status ${response.status}`,
      response.status,
      error.detail ?? null,
    );
  }

  const parsed = schema.safeParse(payload);
  if (!parsed.success) {
    throw new AppApiError("invalid_response", `The API returned an unexpected shape for ${method} ${path}`, response.status);
  }
  return parsed.data;
}

const okResponseSchema = z.object({ ok: z.boolean(), message: z.string().max(400) });

export const login = (email: string, password: string) =>
  authRequest("/auth/login", "POST", loginResponseSchema, { email, password });

export const logout = () => authRequest("/auth/logout", "POST", z.object({ ok: z.boolean() }));

export const forgotPassword = (email: string) =>
  authRequest("/auth/forgot-password", "POST", okResponseSchema, { email });

export const resetPassword = (token: string, password: string) =>
  authRequest("/auth/reset-password", "POST", okResponseSchema, { token, password });

export const fetchSsoProviders = () => authRequest("/auth/sso/providers", "GET", providersResponseSchema);

export async function startSsoLogin(providerId: string): Promise<void> {
  const { redirect_url } = await authRequest(
    `/auth/sso/${encodeURIComponent(providerId)}/start`,
    "GET",
    startResponseSchema,
  );
  window.location.href = redirect_url;
}
