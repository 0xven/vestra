import { readdirSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = resolve(here, "..", "..");
export const SITE_ROOT = resolve(here, "..");

export function readRepo(rel: string): string {
  return readFileSync(resolve(REPO_ROOT, rel), "utf8");
}

export interface CatalogControl {
  control_id: string;
  /** Current shape: the modules that evidence the control. */
  check_modules?: string[];
  /** Legacy single-module shape, still read by the product's loader. */
  check_module?: string | null;
}
export interface Catalog {
  requirement_families: { controls: CatalogControl[] }[];
}

export function readCatalog(rel: string): Catalog {
  return JSON.parse(readRepo(rel)) as Catalog;
}

export function catalogControls(cat: Catalog): CatalogControl[] {
  return cat.requirement_families.flatMap((f) => f.controls);
}

/** Every check module a control declares, in either the current or the legacy shape. */
export function modulesOf(control: CatalogControl): string[] {
  return [...(control.check_modules ?? []), ...(control.check_module ? [control.check_module] : [])];
}

export function declaredModules(cat: Catalog): string[] {
  return [...new Set(catalogControls(cat).flatMap(modulesOf))].sort();
}

export function controlIdsForModule(cat: Catalog, module: string): string[] {
  return catalogControls(cat)
    .filter((c) => modulesOf(c).includes(module))
    .map((c) => c.control_id)
    .sort();
}

export function checkRegistryModules(): string[] {
  const src = readRepo("src/runner.py");
  const block = /CHECK_REGISTRY\s*=\s*\{([\s\S]*?)\n\}/.exec(src);
  if (!block) throw new Error("CHECK_REGISTRY block not found in src/runner.py");
  return [...block[1].matchAll(/"(\w+)"\s*:/g)].map((m) => m[1]).sort();
}

const REGISTRY = "src/integrations/registry.py";

/**
 * The connectors the product registers, as connector id to the display name its `ProviderSpec` gives it.
 * A customer sets up one connector per id, so this is what an integration is. A check can be read through
 * a connector whose name is not the check's own vendor (Intune is read through the Microsoft Entra ID one).
 */
export function productConnectors(): Record<string, string> {
  const registry = readRepo(REGISTRY);
  const block = /PROVIDERS:\s*Dict\[str,\s*_Provider\]\s*=\s*\{([\s\S]*?)\n\}/.exec(registry);
  if (!block) throw new Error(`PROVIDERS block not found in ${REGISTRY}`);
  const ids = [...block[1].matchAll(/"(\w+)"\s*:\s*_Provider\(/g)].map((m) => m[1]);
  const providersDir = resolve(REPO_ROOT, "src/integrations/providers");
  const sources = [registry, ...readdirSync(providersDir).filter((n) => n.endsWith(".py")).map((n) => readRepo(`src/integrations/providers/${n}`))];
  const names = new Map<string, string>();
  for (const src of sources) for (const m of src.matchAll(/\bid="(\w+)",\s*name="([^"]+)"/g)) names.set(m[1], m[2]);
  const out: Record<string, string> = {};
  for (const id of ids) {
    const name = names.get(id);
    if (!name) throw new Error(`no ProviderSpec name found for connector ${id}`);
    out[id] = name;
  }
  return out;
}

/** The connector id each registered check module is read through, from `CHECK_PROVIDERS`. */
export function checkConnectors(): Record<string, string> {
  const block = /CHECK_PROVIDERS:\s*Dict\[str,\s*str\]\s*=\s*\{([\s\S]*?)\n\}/.exec(readRepo(REGISTRY));
  if (!block) throw new Error(`CHECK_PROVIDERS block not found in ${REGISTRY}`);
  return Object.fromEntries([...block[1].matchAll(/"(\w+)"\s*:\s*"(\w+)"/g)].map((m) => [m[1], m[2]]));
}
