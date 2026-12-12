#!/usr/bin/env node
// Checks the production frontend in frontend/dist against the gzip size
// budgets in frontend/bundle-budget.json.
//
//   npm run budget          (after npm run build)
//
// Exit codes:
//   0  every metric is within budget
//   1  one or more metrics are over budget
//   2  the check could not run (dist/ missing, no entry script, bad budget file)
//
// Sizes are gzip at zlib's default level, in KiB (1 KiB = 1024 bytes). Vite's
// build report uses kB (1000 bytes) and its own compressor, so its numbers
// differ slightly. Only this script's numbers are compared with the budgets.

import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";

const FRONTEND_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const DIST_DIR = path.join(FRONTEND_DIR, "dist");
const BUDGET_FILE = path.join(FRONTEND_DIR, "bundle-budget.json");
const KIB = 1024;

// Budget file key, in the order the table prints them.
const METRICS = ["entry JS", "largest other JS chunk", "total JS", "total CSS"];

function cannotRun(message) {
  console.error(`Bundle budget check could not run: ${message}`);
  process.exit(2);
}

function loadBudgets() {
  let parsed;
  try {
    parsed = JSON.parse(readFileSync(BUDGET_FILE, "utf8"));
  } catch (error) {
    cannotRun(`could not read ${path.relative(FRONTEND_DIR, BUDGET_FILE)} (${error.message}).`);
  }
  const budgets = parsed?.budgets;
  if (typeof budgets !== "object" || budgets === null || Array.isArray(budgets)) {
    cannotRun('bundle-budget.json needs a "budgets" object.');
  }
  const unknown = Object.keys(budgets).filter(key => !METRICS.includes(key));
  if (unknown.length > 0) {
    cannotRun(`bundle-budget.json has unknown budget keys: ${unknown.join(", ")}. Expected: ${METRICS.join(", ")}.`);
  }
  for (const metric of METRICS) {
    const value = budgets[metric];
    if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) {
      cannotRun(`bundle-budget.json needs a positive number for "${metric}" (KiB gzip).`);
    }
  }
  return budgets;
}

// The entry chunk is the module script Vite injects into index.html.
function findEntryScript() {
  const indexPath = path.join(DIST_DIR, "index.html");
  if (!existsSync(indexPath)) {
    cannotRun("frontend/dist/index.html is missing. Build first: cd frontend && npm run build");
  }
  const html = readFileSync(indexPath, "utf8");
  for (const [tag] of html.matchAll(/<script\b[^>]*>/gi)) {
    if (!/\btype\s*=\s*["']module["']/i.test(tag)) continue;
    const src = tag.match(/\bsrc\s*=\s*["']([^"']+)["']/i)?.[1];
    if (!src) continue;
    const relative = src.split(/[?#]/)[0].replace(/^\.?\//, "");
    const entryPath = path.resolve(DIST_DIR, relative);
    if (!entryPath.startsWith(DIST_DIR + path.sep) || !existsSync(entryPath)) {
      cannotRun(`the entry script "${src}" in dist/index.html does not resolve to a file in dist/.`);
    }
    return entryPath;
  }
  return cannotRun('dist/index.html has no <script type="module" src="..."> entry. Rebuild with: npm run build');
}

function listFiles(directory) {
  return readdirSync(directory).flatMap(name => {
    const full = path.join(directory, name);
    return statSync(full).isDirectory() ? listFiles(full) : [full];
  });
}

function gzipSize(file) {
  return gzipSync(readFileSync(file)).length;
}

function formatKiB(bytes) {
  return `${(bytes / KIB).toFixed(2)} KiB`;
}

function main() {
  if (!existsSync(DIST_DIR) || !statSync(DIST_DIR).isDirectory()) {
    cannotRun("frontend/dist is missing. Build first: cd frontend && npm run build");
  }
  const budgets = loadBudgets();
  const entryPath = findEntryScript();

  const files = listFiles(DIST_DIR);
  const js = files.filter(file => /\.m?js$/.test(file)).map(file => ({ file, size: gzipSize(file) }));
  const css = files.filter(file => file.endsWith(".css")).map(file => ({ file, size: gzipSize(file) }));
  const sum = items => items.reduce((total, item) => total + item.size, 0);

  const entry = js.find(item => item.file === entryPath);
  if (!entry) cannotRun(`the entry script ${path.relative(DIST_DIR, entryPath)} is not a .js file.`);
  const largestOther = js
    .filter(item => item.file !== entryPath)
    .reduce((largest, item) => (item.size > largest.size ? item : largest), { file: null, size: 0 });

  const sizes = {
    "entry JS": entry.size,
    "largest other JS chunk": largestOther.size,
    "total JS": sum(js),
    "total CSS": sum(css),
  };

  const rows = METRICS.map(metric => {
    const size = sizes[metric];
    const budgetBytes = budgets[metric] * KIB;
    return {
      metric,
      size,
      budgetBytes,
      cells: [metric, formatKiB(size), `${budgets[metric]} KiB`, size <= budgetBytes ? "ok" : "OVER"],
    };
  });

  const header = ["Metric", "Size", "Budget", "Status"];
  const widths = header.map((title, column) =>
    Math.max(title.length, ...rows.map(row => row.cells[column].length)),
  );
  // Text columns align left, number columns align right.
  const line = cells =>
    "  " + cells
      .map((cell, column) => (column === 1 || column === 2 ? cell.padStart(widths[column]) : cell.padEnd(widths[column])))
      .join("   ")
      .trimEnd();

  const relative = file => path.relative(DIST_DIR, file);
  console.log("Vestra bundle budget (gzip, 1 KiB = 1024 bytes)");
  console.log("");
  console.log(line(header));
  for (const row of rows) console.log(line(row.cells));
  console.log("");
  console.log(`  Entry chunk:          ${relative(entryPath)}`);
  console.log(`  Largest other chunk:  ${largestOther.file ? relative(largestOther.file) : "none"}`);
  console.log(`  Files measured:       ${js.length} JS, ${css.length} CSS`);
  console.log("");

  const over = rows.filter(row => row.size > row.budgetBytes);
  if (over.length === 0) {
    console.log(`All ${rows.length} bundle metrics are within budget.`);
    return;
  }
  console.error(`${over.length} bundle metric(s) over budget:`);
  for (const row of over) {
    console.error(
      `  ${row.metric} is ${formatKiB(row.size)}, budget ${budgets[row.metric]} KiB (${formatKiB(row.size - row.budgetBytes)} over)`,
    );
  }
  console.error("If the growth is intended, raise the budget in frontend/bundle-budget.json in the same change and say why.");
  process.exit(1);
}

main();
