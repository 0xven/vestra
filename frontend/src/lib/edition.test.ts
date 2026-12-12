import { afterEach, describe, expect, it, vi } from "vitest";

/** Loads a fresh copy of the module as a build with this flag value would see it. */
async function loadEdition(flag: string | undefined, production: boolean) {
  vi.resetModules();
  vi.stubEnv("VITE_DEMO_SURFACES", flag);
  vi.stubEnv("PROD", production);
  return import("./edition");
}

afterEach(() => {
  vi.unstubAllEnvs();
  vi.resetModules();
});

describe("demoSurfaces", () => {
  it("is on in dev and in tests when the flag is not set", async () => {
    expect((await loadEdition(undefined, false)).demoSurfaces).toBe(true);
    expect((await loadEdition("", false)).demoSurfaces).toBe(true);
  });

  it("is off in a production build when the flag is not set", async () => {
    expect((await loadEdition(undefined, true)).demoSurfaces).toBe(false);
    expect((await loadEdition("", true)).demoSurfaces).toBe(false);
  });

  it("is on in any build when the flag is exactly on", async () => {
    expect((await loadEdition("on", true)).demoSurfaces).toBe(true);
    expect((await loadEdition("on", false)).demoSurfaces).toBe(true);
  });

  it("fails closed on any other value, in dev and in production", async () => {
    for (const flag of ["off", "true", "1", "ON", " on", "yes"]) {
      expect((await loadEdition(flag, true)).demoSurfaces, `${flag} in production`).toBe(false);
      expect((await loadEdition(flag, false)).demoSurfaces, `${flag} in dev`).toBe(false);
    }
  });

  it("loads the Tests page exactly when demo surfaces are on", async () => {
    for (const [flag, production] of [[undefined, false], [undefined, true], ["on", true], ["off", false], ["true", true]] as const) {
      const edition = await loadEdition(flag, production);
      expect(edition.loadTestsPage !== null, `${flag ?? "unset"}, production ${production}`).toBe(edition.demoSurfaces);
    }
  });
});
