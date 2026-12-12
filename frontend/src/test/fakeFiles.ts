/**
 * The upload rules the in-memory fakes share, mirroring the server's
 * (src/appstore/uploads.py): an allowlisted declared type, base64 bytes,
 * not empty, at most 10 MiB, and a display name with no directories. Byte
 * signatures are not checked here; the server tests cover them.
 *
 * Kept free of `vitest` imports so the design preview can load it.
 */

import { fail } from "./fakeHttp";

export const MAX_FILE_BYTES = 10 * 1024 * 1024;
export const FILE_TYPES = new Set([
  "application/pdf", "image/png", "image/jpeg", "image/gif", "image/webp", "text/csv", "text/plain",
  "application/json", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
]);

export interface DecodedUpload {
  filename: string; content_type: string; size_bytes: number; sha256: string; bytes: Uint8Array<ArrayBuffer>;
}

export async function sha256Hex(bytes: Uint8Array<ArrayBuffer>): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return Array.from(digest, byte => byte.toString(16).padStart(2, "0")).join("");
}

/** The checked upload, or the error response the server would send. */
export async function decodeUpload(body: Record<string, unknown>): Promise<DecodedUpload | Response> {
  const contentType = String(body.content_type ?? "").split(";")[0]!.trim().toLowerCase();
  if (!FILE_TYPES.has(contentType)) {
    return fail("validation_failed", "Attach a PDF, PNG, JPEG, GIF, WebP, CSV, text, JSON, XLSX, or DOCX file", 422);
  }
  let binary: string;
  try {
    binary = atob(String(body.data_base64 ?? ""));
  } catch {
    return fail("validation_failed", "The file must be sent as base64", 422);
  }
  if (!binary.length) return fail("validation_failed", "The file is empty", 422);
  if (binary.length > MAX_FILE_BYTES) return fail("validation_failed", "A file can be at most 10 MiB", 422);
  const bytes = Uint8Array.from(binary, character => character.charCodeAt(0));
  return {
    filename: String(body.filename ?? "file").split(/[/\\]/).pop() || "file",
    content_type: contentType, size_bytes: bytes.length, sha256: await sha256Hex(bytes), bytes,
  };
}

/** A download response carrying the stored bytes, as the server's attachment would. */
export function fileResponse(bytes: Uint8Array<ArrayBuffer>, contentType: string, filename: string): Response {
  return new Response(new Blob([bytes]), {
    status: 200,
    headers: { "Content-Type": contentType, "Content-Disposition": `attachment; filename="${filename}"` },
  });
}
