/**
 * Browser-side checks for a file about to be uploaded, shared by evidence
 * documents and vendor documents. The server applies the same rules
 * (src/appstore/uploads.py) and is the authority; checking here first saves a
 * 10 MB round trip that would only be refused.
 */

import { DOCUMENT_FILE_TYPES, MAX_DOCUMENT_FILE_BYTES } from "./appApi";

export const FILE_TYPE_LABEL: Readonly<Record<string, string>> = {
  "application/pdf": "PDF", "image/png": "PNG", "image/jpeg": "JPEG", "image/gif": "GIF", "image/webp": "WebP",
  "text/csv": "CSV", "text/plain": "Text", "application/json": "JSON",
  "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": "XLSX",
  "application/vnd.openxmlformats-officedocument.wordprocessingml.document": "DOCX",
};

/** The `accept` attribute for a file input: every allowed extension and type. */
export const ACCEPTED_FILES = [
  ...Object.keys(DOCUMENT_FILE_TYPES).map(extension => `.${extension}`), ...Object.keys(FILE_TYPE_LABEL),
].join(",");

export const ACCEPTED_FILES_COPY = "PDF, PNG, JPEG, GIF, WebP, CSV, text, JSON, XLSX, or DOCX";

export function fileSize(bytes: number) {
  if (bytes < 1024) return `${bytes} ${bytes === 1 ? "byte" : "bytes"}`;
  if (bytes < 1024 * 1024) return `${Math.round(bytes / 1024)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

/** The declared type when the server accepts it, else one inferred from the extension, else null. */
export function acceptedType(file: File): string | null {
  const declared = (file.type.split(";")[0] ?? "").trim().toLowerCase();
  if (declared in FILE_TYPE_LABEL) return declared;
  const extension = file.name.includes(".") ? (file.name.split(".").pop() ?? "").toLowerCase() : "";
  return DOCUMENT_FILE_TYPES[extension] ?? null;
}

export type UploadCheck =
  | { ok: true; contentType: string }
  | { ok: false; title: string; body: string };

/** Size and type, checked before the file is read. `emptyHint` says what the file should hold. */
export function checkUpload(file: File, emptyHint: string): UploadCheck {
  if (file.size > MAX_DOCUMENT_FILE_BYTES) {
    return { ok: false, title: "File too large", body: "Attach files up to 10 MB each." };
  }
  if (file.size === 0) return { ok: false, title: "File is empty", body: emptyHint };
  const contentType = acceptedType(file);
  if (!contentType) {
    return { ok: false, title: "File type not accepted", body: `Attach a ${ACCEPTED_FILES_COPY} file.` };
  }
  return { ok: true, contentType };
}

/** The file's bytes as base64, which is how the JSON API carries them. */
export function readAsBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const result = typeof reader.result === "string" ? reader.result : "";
      const comma = result.indexOf(",");
      if (comma < 0) reject(new Error("unreadable"));
      else resolve(result.slice(comma + 1));
    };
    reader.onerror = () => reject(reader.error ?? new Error("unreadable"));
    reader.readAsDataURL(file);
  });
}
