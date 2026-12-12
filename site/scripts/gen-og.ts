// One-off: renders favicon.svg, apple-touch-icon.png, and the 1200x630 social
// images in public/og from original SVG. Run `npm run og` and commit the PNGs.
// Not part of `npm run build`. Uses `sharp`, which Astro already depends on.
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import sharp from "sharp";
import { BRAND, MARK_PATH, WORDMARK } from "../src/data/brand";
import { FRAMEWORKS, TIER_LABEL } from "../src/data/claims";

// Must match TAGLINE in src/data/site.ts. Not imported: site.ts reads Astro's
// import.meta.env, which tsx does not provide, so loading it here throws.
const TAGLINE = "Proof-gated compliance, risk, and customer trust.";

const OUT = join(import.meta.dirname, "..", "public", "og");
const MAX_TITLE_WIDTH = 1020;

const BG = "#07090f";
const SURFACE = "#0d111a";
const PANEL = "#141926";
const INK = "#f4f6fb";
const MUTED = "#a9b4c7";
const ACCENT = "#6b9eff";
const ACCENT_SOLID = "#3b5bfd";
const SANS = "Figtree, Helvetica Neue, Helvetica, Arial, sans-serif";
const MONO = "IBM Plex Mono, ui-monospace, SFMono-Regular, Menlo, monospace";

const escapeXml = (s: string): string =>
  s.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");

const faviconSvg =
  `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">` +
  `<defs><linearGradient id="v" x1="4" y1="5" x2="28" y2="27" gradientUnits="userSpaceOnUse">` +
  `<stop offset="0%" stop-color="${INK}"/><stop offset="100%" stop-color="${ACCENT}"/>` +
  `</linearGradient></defs>` +
  `<rect width="32" height="32" rx="7" fill="${BG}"/>` +
  `<rect x="0.75" y="0.75" width="30.5" height="30.5" rx="6.25" fill="none" stroke="${ACCENT_SOLID}" stroke-opacity="0.4" stroke-width="1.5"/>` +
  `<path d="${MARK_PATH}" fill="url(#v)" fill-rule="evenodd"/>` +
  `</svg>\n`;

writeFileSync(join(OUT, "..", "favicon.svg"), faviconSvg);
await sharp(Buffer.from(faviconSvg)).resize(180, 180).png().toFile(join(OUT, "..", "apple-touch-icon.png"));

const framework = (slug: string) => FRAMEWORKS.find((x) => x.slug === slug);
const modeled = (slug: string): string => {
  const f = framework(slug);
  return `${f?.controlCount} ${f?.unit ?? "controls"} modeled in ${BRAND}`;
};
const tierLabel = (slug: string): string => {
  const f = framework(slug);
  return f ? TIER_LABEL[f.tier] : "Planned";
};

const IMAGES = [
  { file: "default", eyebrow: "PROOF-GATED COMPLIANCE", title: TAGLINE, sub: `${BRAND} | Automated checks, append-only evidence, and Trust Center` },
  { file: "pci-dss", eyebrow: "LIVE FRAMEWORK CATALOG", title: "PCI DSS v4.0.1", sub: modeled("pci-dss") },
  { file: "soc-2", eyebrow: "LIVE FRAMEWORK CATALOG", title: "SOC 2", sub: modeled("soc-2") },
  { file: "iso-27001", eyebrow: "FRAMEWORK ROADMAP", title: "ISO 27001:2022", sub: `${tierLabel("iso-27001")} at ${BRAND}` },
];

// Shrink title font size until it fits inside the 1020px column.
const titleSize = (title: string): number => {
  let size = 68;
  while (size > 38 && title.length * size * 0.56 > MAX_TITLE_WIDTH) size -= 2;
  return size;
};

const svg = (eyebrow: string, title: string, sub: string) => `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630">
  <defs>
    <radialGradient id="aura" cx="82%" cy="18%" r="65%">
      <stop offset="0%" stop-color="${ACCENT_SOLID}" stop-opacity="0.28"/>
      <stop offset="55%" stop-color="${ACCENT}" stop-opacity="0.08"/>
      <stop offset="100%" stop-color="${BG}" stop-opacity="0"/>
    </radialGradient>
    <linearGradient id="markGrad" x1="4" y1="5" x2="28" y2="27" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="${INK}"/>
      <stop offset="100%" stop-color="${ACCENT}"/>
    </linearGradient>
    <pattern id="grid" width="48" height="48" patternUnits="userSpaceOnUse">
      <path d="M 48 0 L 0 0 0 48" fill="none" stroke="#ffffff" stroke-opacity="0.045" stroke-width="1"/>
    </pattern>
  </defs>
  <rect width="1200" height="630" fill="${BG}"/>
  <rect width="1200" height="630" fill="url(#grid)"/>
  <rect width="1200" height="630" fill="url(#aura)"/>
  <rect x="48" y="48" width="1104" height="534" rx="20" fill="${SURFACE}" fill-opacity="0.72" stroke="#ffffff" stroke-opacity="0.1" stroke-width="1.5"/>
  <g transform="translate(88 92) scale(2.25)">
    <rect width="32" height="32" rx="7" fill="${PANEL}" stroke="${ACCENT_SOLID}" stroke-opacity="0.45" stroke-width="1.2"/>
    <path d="${MARK_PATH}" fill="url(#markGrad)" fill-rule="evenodd"/>
  </g>
  <text x="180" y="142" font-family="${SANS}" font-size="38" font-weight="700" letter-spacing="-0.02em" fill="${INK}">${escapeXml(WORDMARK)}</text>
  <text x="88" y="256" font-family="${MONO}" font-size="18" font-weight="500" letter-spacing="0.12em" fill="${ACCENT}">${escapeXml(eyebrow)}</text>
  <text x="88" y="348" font-family="${SANS}" font-size="${titleSize(title)}" font-weight="700" letter-spacing="-0.03em" fill="${INK}">${escapeXml(title)}</text>
  <text x="88" y="420" font-family="${SANS}" font-size="30" font-weight="400" fill="${MUTED}">${escapeXml(sub)}</text>
  <line x1="88" y1="494" x2="1112" y2="494" stroke="#ffffff" stroke-opacity="0.1" stroke-width="1"/>
  <rect x="88" y="520" width="84" height="4" rx="2" fill="${ACCENT_SOLID}"/>
  <text x="190" y="530" font-family="${MONO}" font-size="20" fill="${MUTED}">vestra.example</text>
</svg>`;

for (const { file, eyebrow, title, sub } of IMAGES) {
  const png = await sharp(Buffer.from(svg(eyebrow, title, sub))).png().toBuffer();
  writeFileSync(join(OUT, `${file}.png`), png);
  console.log(`public/og/${file}.png ${png.length} bytes`);
}
