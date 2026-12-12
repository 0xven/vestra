// Walks dist/**/*.html and resolves every root-relative href/src against dist.
// Exits 1 listing broken links. Query strings and fragments are ignored for
// resolution; fragments are also checked against ids in the target page.
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";

const DIST = join(import.meta.dirname, "..", "dist");

function walk(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const full = join(dir, name);
    return statSync(full).isDirectory() ? walk(full) : [full];
  });
}

function resolve(path: string): string | null {
  const clean = path.replace(/\/$/, "");
  const candidates = [join(DIST, clean), join(DIST, `${clean}.html`), join(DIST, clean, "index.html")];
  return candidates.find((c) => existsSync(c) && statSync(c).isFile()) ?? null;
}

const files = walk(DIST);
const pages = files.filter((f) => f.endsWith(".html"));
const idCache = new Map<string, Set<string>>();
const idsOf = (file: string) => {
  let ids = idCache.get(file);
  if (!ids) {
    ids = new Set([...readFileSync(file, "utf8").matchAll(/\sid="([^"]+)"/g)].map((m) => m[1] ?? ""));
    idCache.set(file, ids);
  }
  return ids;
};

const broken: string[] = [];
let checked = 0;
for (const page of pages) {
  const html = readFileSync(page, "utf8");
  for (const m of html.matchAll(/\s(?:href|src)="([^"]*)"/g)) {
    const raw = (m[1] ?? "").replaceAll("&amp;", "&");
    if (!raw.startsWith("/") || raw.startsWith("//")) continue;
    checked++;
    const [beforeHash = "", hash] = raw.split("#");
    const pathname = beforeHash.split("?")[0] ?? "";
    const target = resolve(pathname);
    if (!target) {
      broken.push(`${relative(DIST, page)} -> ${raw}`);
    } else if (hash && target.endsWith(".html") && !idsOf(target).has(hash)) {
      broken.push(`${relative(DIST, page)} -> ${raw} (no #${hash})`);
    }
  }
}

if (broken.length) {
  console.error(`${broken.length} broken links:\n${broken.join("\n")}`);
  process.exit(1);
}
console.log(`0 broken links (${checked} checked in ${pages.length} pages)`);
