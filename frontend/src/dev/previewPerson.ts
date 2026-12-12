/**
 * Which sample person the dev-only design preview acts as (`?as=`).
 *
 * Pure and dependency-free so it is unit tested without loading the fakes;
 * `designPreview.ts` passes in the sample people from `src/test/fakeApi.ts`.
 */

export interface PreviewPerson { id: string; role: string }

/**
 * Resolves an `?as=` value to a sample user id. A user id picks that person;
 * a role (`admin`, `approver`, `owner`, `employee`, `auditor`) picks the first
 * person holding it; anything else, or nothing, picks the admin. Returns null
 * only when there are no people at all.
 */
export function resolvePreviewPerson(value: string | null | undefined, people: readonly PreviewPerson[]): string | null {
  const wanted = (value ?? "").trim().toLowerCase();
  const match = wanted
    ? people.find(person => person.id === wanted) ?? people.find(person => person.role === wanted)
    : undefined;
  return (match ?? people.find(person => person.role === "admin") ?? people[0])?.id ?? null;
}
