/**
 * The one build-time switch for local demo surfaces: pages and panels that show
 * simulated results held in the browser (the Tests catalog and its "Run all"
 * button, the Monitoring product event stream). None of it is audit evidence,
 * and the server refuses demo check runs in production, so a production build
 * must not offer any of it.
 *
 *   VITE_DEMO_SURFACES=on                demo surfaces are shown, in any build
 *   VITE_DEMO_SURFACES=<anything else>   hidden, in any build (fails closed)
 *   not set (or empty)                   shown in `vite` dev and in tests,
 *                                        hidden in `vite build`
 *
 * Only the exact value "on" opts in, so a typo such as "true" or "ON" hides the
 * demo surfaces rather than leaking them into a production build.
 *
 * Every demo surface reads `demoSurfaces` from here and nowhere else.
 */
const on = import.meta.env.VITE_DEMO_SURFACES === "on"
  || (!import.meta.env.VITE_DEMO_SURFACES && !import.meta.env.PROD);

export const demoSurfaces: boolean = on;

/**
 * The loader for the demo-only Tests page (`null` when demo surfaces are off).
 *
 * It lives here, behind the same `on` constant, so the bundler can fold `on` to
 * `false` while it scans this module and never sees the `import()`: a production
 * build then drops the Tests page and its sample catalog from the bundle instead
 * of emitting a chunk nothing can reach. A flag read from another module is only
 * folded after the module graph is built, which is too late to drop the chunk.
 */
export const loadTestsPage = on ? () => import("../pages/TestsPage") : null;
