/**
 * Who the in-memory fakes treat as signed in.
 *
 * Kept free of any `vitest` import so the fakes can also run in the browser
 * for the dev-only design preview (`src/dev/designPreview.ts`). Tests keep
 * importing these through `fakeSession.ts`, which re-exports them.
 */

let currentActorId: string | null = null;

export function writeActingAs(userId: string | null): void {
  currentActorId = userId;
}

export function readActingAs(): string | null {
  return currentActorId;
}
