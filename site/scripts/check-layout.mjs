// Layout, font, theme, and interactive QA for the local Vestra public site.
// Run against `astro preview` (see RUNBOOK.md).
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { mkdir, mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { chromium } from "playwright";

const url = process.env.SITE_PREVIEW_URL || "http://127.0.0.1:4321";
const output = process.env.LAYOUT_OUTPUT_DIR || (await mkdtemp(join(tmpdir(), "vestra-layout-")));
const VIEWPORTS = [320, 390, 760, 761, 820, 959, 960, 1024, 1440, 1920];
const SCREENSHOT_WIDTHS = new Set([390, 820, 1440]);
const INTERACTIVE_VIEWPORTS = [
  { name: "desktop-1440x900", width: 1440, height: 900 },
  { name: "mobile-390x844", width: 390, height: 844 },
];

function resolveChromiumExecutable() {
  const candidates = [
    process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE,
    (() => {
      try {
        return chromium.executablePath();
      } catch {
        return undefined;
      }
    })(),
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/usr/bin/google-chrome",
  ].filter(Boolean);

  for (const candidate of candidates) {
    if (existsSync(candidate)) return candidate;
  }
  return undefined;
}

async function clickVisibleThemeToggle(page) {
  const toggle = page.locator("button[data-theme-toggle]:visible").first();
  await toggle.waitFor({ state: "visible", timeout: 5000 });
  await toggle.scrollIntoViewIfNeeded();
  await toggle.click();
}

async function inspectLayoutAndFonts(page, width, themeLabel, errors) {
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.evaluate(() => document.fonts.ready);

  const metrics = await page.evaluate(() => {
    const docEl = document.documentElement;
    const rectOf = (selector) => {
      const el = document.querySelector(selector);
      if (!el) return null;
      const r = el.getBoundingClientRect();
      return {
        top: r.top,
        bottom: r.bottom,
        left: r.left,
        right: r.right,
        width: r.width,
        height: r.height,
        visible: typeof el.checkVisibility === "function" ? el.checkVisibility() : r.width > 0 && r.height > 0,
      };
    };

    const header = rectOf(".site-header");
    const heroTitle = rectOf("#hero-title");
    const heroHeader = rectOf(".hero-header");
    const heroConsole = rectOf(".hero-console");

    const headlineNonOverlapping =
      Boolean(heroHeader && heroConsole) &&
      (heroHeader.bottom <= heroConsole.top + 1 || heroHeader.right <= heroConsole.left + 1);

    const loadedFonts = [...document.fonts]
      .filter((f) => f.status === "loaded")
      .map((f) => f.family.replaceAll('"', ""));

    const hasScrollAncestor = (el) => {
      let cur = el.parentElement;
      while (cur && cur !== document.body) {
        const style = getComputedStyle(cur);
        if (/(auto|scroll)/.test(style.overflowX)) return true;
        cur = cur.parentElement;
      }
      return false;
    };

    const outside = [...document.querySelectorAll("header a, main h1, main h2, main p, main summary, main a, footer a")]
      .filter((node) => {
        if (typeof node.checkVisibility === "function" && !node.checkVisibility()) return false;
        const r = node.getBoundingClientRect();
        return r.width > 0 && r.height > 0 && !hasScrollAncestor(node);
      })
      .filter((node) => {
        const r = node.getBoundingClientRect();
        return r.left < -1 || r.right > window.innerWidth + 1;
      })
      .map((node) => ({
        tag: node.tagName.toLowerCase(),
        text: node.textContent.trim().slice(0, 48),
        left: Math.round(node.getBoundingClientRect().left),
        right: Math.round(node.getBoundingClientRect().right),
      }));

    return {
      themeAttr: docEl.getAttribute("data-theme"),
      themeColor: document.querySelector("meta[data-theme-color]")?.getAttribute("content") ?? null,
      innerWidth: window.innerWidth,
      scrollWidth: docEl.scrollWidth,
      overflowPx: docEl.scrollWidth - window.innerWidth,
      headerHeight: header ? Math.round(header.height * 10) / 10 : null,
      heroTitleVisible: Boolean(heroTitle && heroTitle.visible && heroTitle.width > 0 && heroTitle.height > 0),
      heroConsoleVisible: Boolean(heroConsole && heroConsole.visible && heroConsole.width > 0 && heroConsole.height > 0),
      heroHeaderBottom: heroHeader ? Math.round(heroHeader.bottom) : null,
      heroConsoleTop: heroConsole ? Math.round(heroConsole.top) : null,
      headlineNonOverlapping,
      loadedFonts: [...new Set(loadedFonts)],
      outside,
    };
  });

  const cdp = await page.context().newCDPSession(page);
  await cdp.send("DOM.enable");
  await cdp.send("CSS.enable");
  const { root } = await cdp.send("DOM.getDocument");

  const fontChecks = [
    { selector: "#hero-title", pattern: /figtree/i, label: "Figtree Variable on #hero-title" },
    { selector: ".hero-sub", pattern: /figtree/i, label: "Figtree Variable on .hero-sub" },
    { selector: "[data-console-url-display]", pattern: /ibm plex mono/i, label: "IBM Plex Mono on [data-console-url-display]" },
  ];

  const cdpFontResults = [];
  for (const check of fontChecks) {
    const { nodeId } = await cdp.send("DOM.querySelector", { nodeId: root.nodeId, selector: check.selector });
    const { fonts } = nodeId
      ? await cdp.send("CSS.getPlatformFontsForNode", { nodeId })
      : { fonts: [] };
    const matched = fonts.some((font) => font.isCustomFont && check.pattern.test(font.familyName));
    cdpFontResults.push({
      label: check.label,
      matched,
      families: fonts.map((f) => `${f.familyName}${f.isCustomFont ? " (custom)" : ""}`),
    });
  }
  await cdp.detach();

  const failures = [];
  const expectedTheme = themeLabel === "dark" ? "dark" : "light";
  const expectedThemeColor = themeLabel === "dark" ? "#07090f" : "#f7f8fb";

  if (metrics.themeAttr !== expectedTheme) {
    failures.push(`data-theme=${metrics.themeAttr}, expected ${expectedTheme}`);
  }
  if (metrics.themeColor !== expectedThemeColor) {
    failures.push(`meta[data-theme-color]=${metrics.themeColor}, expected ${expectedThemeColor}`);
  }
  if (metrics.scrollWidth > metrics.innerWidth + 1) {
    failures.push(`horizontal overflow: scrollWidth=${metrics.scrollWidth}px > innerWidth=${metrics.innerWidth}px (+${metrics.overflowPx}px)`);
  }
  if (metrics.headerHeight === null || metrics.headerHeight >= 90) {
    failures.push(`.site-header height=${metrics.headerHeight}px (expected < 90px)`);
  }
  if (!metrics.heroTitleVisible) {
    failures.push("#hero-title is not visible");
  }
  if (!metrics.heroConsoleVisible) {
    failures.push(".hero-console is not visible");
  }
  if (!metrics.headlineNonOverlapping) {
    failures.push(`hero headline overlaps .hero-console (headerBottom=${metrics.heroHeaderBottom}, consoleTop=${metrics.heroConsoleTop})`);
  }
  if (metrics.outside.length > 0) {
    failures.push(`elements outside viewport: ${JSON.stringify(metrics.outside.slice(0, 5))}`);
  }
  if (!metrics.loadedFonts.includes("Figtree Variable")) {
    failures.push(`Figtree Variable missing from document.fonts (${metrics.loadedFonts.join(", ")})`);
  }
  if (!metrics.loadedFonts.includes("IBM Plex Mono")) {
    failures.push(`IBM Plex Mono missing from document.fonts (${metrics.loadedFonts.join(", ")})`);
  }
  for (const fc of cdpFontResults) {
    if (!fc.matched) {
      failures.push(`CDP font check failed for ${fc.label}: got [${fc.families.join(", ")}]`);
    }
  }
  if (errors.length > 0) {
    failures.push(`page/console errors: ${errors.join(" | ")}`);
  }

  return { metrics, cdpFontResults, failures };
}

async function runInteractiveChecks(browser, viewport) {
  const page = await browser.newPage({
    viewport: { width: viewport.width, height: viewport.height },
    reducedMotion: "reduce",
  });
  const errors = [];
  page.on("pageerror", (err) => errors.push(`pageerror: ${err.message}`));
  page.on("console", (msg) => {
    if (msg.type() === "error") errors.push(`console.error: ${msg.text()}`);
  });

  const results = [];
  const record = async (name, fn) => {
    try {
      const detail = await fn();
      results.push({ name, passed: true, detail });
      console.log(`  [PASS] ${viewport.name} :: ${name}${detail ? ` (${detail})` : ""}`);
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      results.push({ name, passed: false, detail: message });
      console.error(`  [FAIL] ${viewport.name} :: ${name} -> ${message}`);
    }
  };

  try {
    await page.goto(url, { waitUntil: "networkidle" });
    await page.evaluate(() => document.fonts.ready);

    await record("hero-4-tab-console", async () => {
      const urlDisplay = page.locator("[data-hero-showcase] [data-console-url-display]");
      assert.equal((await urlDisplay.textContent()).trim(), "app.vestra.example/monitoring");

      const expectedTabs = [
        { id: "hero-tab-common", panel: "hero-panel-common", url: "app.vestra.example/common-controls" },
        { id: "hero-tab-mcp", panel: "hero-panel-mcp", url: "app.vestra.example/integrations/mcp" },
        { id: "hero-tab-trust", panel: "hero-panel-trust", url: "app.vestra.example/trust-center" },
        { id: "hero-tab-checks", panel: "hero-panel-checks", url: "app.vestra.example/monitoring" },
      ];

      for (const item of expectedTabs) {
        const tab = page.locator(`#${item.id}`);
        await tab.scrollIntoViewIfNeeded();
        await tab.click();
        assert.equal(await tab.getAttribute("aria-selected"), "true", `${item.id} should be selected`);
        assert.equal(await page.locator(`#${item.panel}`).isVisible(), true, `${item.panel} should be visible`);
        assert.equal((await urlDisplay.textContent()).trim(), item.url, `URL display mismatch on ${item.id}`);
      }

      // Keyboard ArrowRight from Checks Ledger should move to Common Controls.
      await page.locator("#hero-tab-checks").focus();
      await page.keyboard.press("ArrowRight");
      assert.equal(await page.locator("#hero-tab-common").getAttribute("aria-selected"), "true");
      assert.equal((await urlDisplay.textContent()).trim(), "app.vestra.example/common-controls");
      return "4 tabs + URL bar + ArrowRight verified";
    });

    await record("connector-explorer-8-connectors-and-filters", async () => {
      const explorer = page.locator("[data-connector-explorer]");
      const tabs = explorer.locator('[role="tab"]');
      const count = await tabs.count();
      assert.equal(count, 8, `expected 8 connector tabs, got ${count}`);

      const readout = explorer.locator("[data-connector-count]");

      // Switch to GitHub (4 checks: 1 PCI DSS, 4 SOC 2).
      const githubTab = explorer.locator("#home-conn-tab-github");
      await githubTab.scrollIntoViewIfNeeded();
      await githubTab.click();
      assert.equal(await githubTab.getAttribute("aria-selected"), "true");
      assert.equal(await explorer.locator("#home-conn-panel-github").isVisible(), true);

      const pciBtn = explorer.locator('button[data-fw-filter="pci-dss"]');
      const soc2Btn = explorer.locator('button[data-fw-filter="soc-2"]');
      const allBtn = explorer.locator('button[data-fw-filter="all"]');

      await pciBtn.click();
      assert.equal(await pciBtn.getAttribute("aria-pressed"), "true");
      const githubPciVisible = await explorer.locator("#home-conn-panel-github [data-check-item]:visible").count();
      assert.equal(githubPciVisible, 1, `expected 1 PCI DSS check for GitHub, got ${githubPciVisible}`);
      assert.match((await readout.textContent()).trim(), /GitHub:.*PCI DSS/);

      await soc2Btn.click();
      assert.equal(await soc2Btn.getAttribute("aria-pressed"), "true");
      const githubSoc2Visible = await explorer.locator("#home-conn-panel-github [data-check-item]:visible").count();
      assert.equal(githubSoc2Visible, 4, `expected 4 SOC 2 checks for GitHub, got ${githubSoc2Visible}`);
      assert.match((await readout.textContent()).trim(), /GitHub:.*SOC 2/);

      // Switch to Slack (0 PCI DSS checks, 1 SOC 2 check) and test empty-state filter.
      const slackTab = explorer.locator("#home-conn-tab-slack");
      await slackTab.click();
      assert.equal(await explorer.locator("#home-conn-panel-slack").isVisible(), true);
      await pciBtn.click();
      assert.equal(await explorer.locator("#home-conn-panel-slack [data-empty-filter]").isVisible(), true);
      assert.match((await readout.textContent()).trim(), /Slack:.*No PCI DSS checks/);

      // Reset filter back to All and verify Microsoft Entra ID (6 checks).
      await allBtn.click();
      assert.equal(await allBtn.getAttribute("aria-pressed"), "true");
      await explorer.locator("#home-conn-tab-microsoft-entra-id").click();
      const entraCount = await explorer.locator("#home-conn-panel-microsoft-entra-id [data-check-item]:visible").count();
      assert.equal(entraCount, 6, `expected 6 checks for Microsoft Entra ID, got ${entraCount}`);
      return "8 connectors, GitHub PCI/SOC2 filter, Slack empty filter, Entra 6 checks verified";
    });

    await record("mcp-4-client-switcher", async () => {
      const mcp = page.locator("[data-mcp-switcher]");
      const expectedClients = [
        { label: "Claude Desktop", snippet: "VESTRA_MCP_TOKEN" },
        { label: "Cursor", snippet: "Authorization" },
        { label: "Antigravity", snippet: "serverUrl" },
        { label: "HTTP / cURL", snippet: "/api/v1/mcp" },
      ];

      for (const client of expectedClients) {
        const tab = mcp.locator('[role="tab"]', { hasText: client.label });
        await tab.scrollIntoViewIfNeeded();
        await tab.click();
        assert.equal(await tab.getAttribute("aria-selected"), "true", `${client.label} tab should be selected`);
        const panelId = await tab.getAttribute("aria-controls");
        const panel = mcp.locator(`#${panelId}`);
        assert.equal(await panel.isVisible(), true, `${client.label} panel should be visible`);
        const codeText = (await panel.locator("pre code").textContent()) || "";
        assert.ok(codeText.includes(client.snippet), `${client.label} snippet missing ${client.snippet}`);
      }
      return "Claude Desktop, Cursor, Antigravity, HTTP / cURL verified";
    });

    await record("privacy-4-tab-switcher-and-regulator-clocks", async () => {
      const privacy = page.locator("[data-privacy-tabs]");
      const tabSequence = ["Notice Versions", "Consent Ledger", "Regulator Clocks", "Rights Inbox", "Regulator Clocks"];

      for (const label of tabSequence) {
        const tab = privacy.locator('[role="tab"]', { hasText: label });
        await tab.scrollIntoViewIfNeeded();
        await tab.click();
        assert.equal(await tab.getAttribute("aria-selected"), "true", `${label} should be selected`);
      }

      const clocksPanel = privacy.locator("#privacy-panel-clocks");
      assert.equal(await clocksPanel.isVisible(), true, "Regulator Clocks panel should be visible");
      const unverifiedBadges = clocksPanel.locator(".badge--unverified");
      const badgeCount = await unverifiedBadges.count();
      assert.equal(badgeCount, 4, `expected 4 Unverified rule badges, got ${badgeCount}`);
      const badgeTexts = await unverifiedBadges.allTextContents();
      for (const txt of badgeTexts) {
        assert.equal(txt.trim(), "Unverified rule");
      }
      const panelText = (await clocksPanel.textContent()) || "";
      for (const regulator of ["CERT-In", "DPDP", "RBI", "SEBI"]) {
        assert.ok(panelText.includes(regulator), `missing ${regulator} row`);
      }
      assert.ok(panelText.includes("Deadlines are research grade and not yet confirmed by counsel."));
      return "4 tabs + 4 Unverified rule badges (CERT-In, DPDP, RBI, SEBI) verified";
    });

    await record("theme-toggle-and-reload-persistence", async () => {
      assert.equal(await page.evaluate(() => document.documentElement.getAttribute("data-theme")), "dark");

      await clickVisibleThemeToggle(page);
      await page.waitForFunction(() => document.documentElement.getAttribute("data-theme") === "light");
      assert.equal(await page.evaluate(() => localStorage.getItem("vestra-theme")), "light");

      await page.reload({ waitUntil: "networkidle" });
      assert.equal(await page.evaluate(() => document.documentElement.getAttribute("data-theme")), "light");
      assert.equal(await page.evaluate(() => localStorage.getItem("vestra-theme")), "light");

      await clickVisibleThemeToggle(page);
      await page.waitForFunction(() => document.documentElement.getAttribute("data-theme") === "dark");
      assert.equal(await page.evaluate(() => localStorage.getItem("vestra-theme")), "dark");

      await page.reload({ waitUntil: "networkidle" });
      assert.equal(await page.evaluate(() => document.documentElement.getAttribute("data-theme")), "dark");
      return "dark -> light -> reload -> dark -> reload verified";
    });

    if (viewport.width < 960) {
      await record("mobile-nav-dialog", async () => {
        const navToggle = page.locator(".site-header .nav-toggle");
        await navToggle.scrollIntoViewIfNeeded();
        await navToggle.click();
        const dialog = page.locator(".site-header dialog");
        assert.equal(await dialog.evaluate((el) => el.open), true, "mobile nav dialog should open");
        await dialog.locator(".close-menu").click();
        assert.equal(await dialog.evaluate((el) => el.open), false, "mobile nav dialog should close");
        return "mobile dialog open/close verified";
      });
    }

    await record("zero-console-and-page-errors", async () => {
      assert.deepEqual(errors, [], `unexpected runtime errors: ${errors.join(" | ")}`);
      return "0 pageerror, 0 console.error";
    });
  } finally {
    await page.close();
  }

  return results;
}

await mkdir(output, { recursive: true });
const executablePath = resolveChromiumExecutable();
console.log(`Preview URL: ${url}`);
console.log(`Screenshots: ${output}`);
console.log(`Chromium: ${executablePath ?? "Playwright default"}`);

const browser = await chromium.launch(executablePath ? { executablePath } : {});
const layoutFailures = [];
const interactiveFailures = [];

try {
  console.log("\n=== Layout & Font Checks (10 viewports x 2 themes) ===");
  for (const width of VIEWPORTS) {
    const height = width <= 420 ? 844 : 900;
    const page = await browser.newPage({
      viewport: { width, height },
      reducedMotion: "reduce",
    });
    const errors = [];
    page.on("pageerror", (err) => errors.push(`pageerror: ${err.message}`));
    page.on("console", (msg) => {
      if (msg.type() === "error") errors.push(`console.error: ${msg.text()}`);
    });

    try {
      await page.goto(url, { waitUntil: "networkidle" });
      await page.evaluate(() => document.fonts.ready);

      for (const theme of ["dark", "light"]) {
        if (theme === "light") {
          await clickVisibleThemeToggle(page);
          await page.waitForFunction(() => document.documentElement.getAttribute("data-theme") === "light");
        }

        const { metrics, failures } = await inspectLayoutAndFonts(page, width, theme, errors);
        const tag = `${width}px ${theme}`;
        const summary = `scrollWidth=${metrics.scrollWidth}/${metrics.innerWidth}px header=${metrics.headerHeight}px heroBottom=${metrics.heroHeaderBottom}px consoleTop=${metrics.heroConsoleTop}px`;

        if (SCREENSHOT_WIDTHS.has(width)) {
          await page.evaluate(() => window.scrollTo(0, 0));
          await page.screenshot({
            path: join(output, `${width}-${theme}.png`),
            fullPage: true,
            style: "astro-dev-toolbar { display: none !important; }",
          });
        }

        if (failures.length === 0) {
          console.log(`  [PASS] ${tag} (${summary})`);
        } else {
          console.error(`  [FAIL] ${tag} (${summary}) -> ${failures.join("; ")}`);
          layoutFailures.push({ tag, summary, failures });
        }
      }
    } finally {
      await page.close();
    }
  }

  console.log("\n=== Interactive Checks (1440x900 & 390x844) ===");
  for (const viewport of INTERACTIVE_VIEWPORTS) {
    const results = await runInteractiveChecks(browser, viewport);
    for (const item of results) {
      if (!item.passed) {
        interactiveFailures.push({ viewport: viewport.name, ...item });
      }
    }
  }
} finally {
  await browser.close();
}

console.log(`\nSummary: layout_failures=${layoutFailures.length}, interactive_failures=${interactiveFailures.length}`);
console.log(`Screenshots saved to: ${output}`);

if (layoutFailures.length > 0 || interactiveFailures.length > 0) {
  process.exitCode = 1;
}
