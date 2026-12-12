// Runs after `astro build`: writes dist/_headers from config/headers.ts.
// PUBLIC_ANALYTICS_TOKEN must be the same value Base.astro saw at build time.
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { renderHeadersFile, securityHeaders } from "../config/headers";

const dist = join(import.meta.dirname, "..", "dist");
const analytics = Boolean(process.env.PUBLIC_ANALYTICS_TOKEN);
writeFileSync(join(dist, "_headers"), renderHeadersFile(securityHeaders({ analytics })));
console.log(`dist/_headers written (analytics ${analytics ? "on" : "off"})`);
