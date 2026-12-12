import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { initTabs } from "../src/scripts/tabs";

type Listener = (event: unknown) => void;

class MockDocument {
  activeElement: MockElement | null = null;
  private readonly elementsById = new Map<string, MockElement>();

  register(el: MockElement): void {
    if (el.id) this.elementsById.set(el.id, el);
  }

  getElementById(id: string): MockElement | null {
    return this.elementsById.get(id) ?? null;
  }
}

class MockElement {
  readonly tagName: string;
  readonly ownerDocument: MockDocument;
  parentElement: MockElement | null = null;
  readonly children: MockElement[] = [];
  disabled = false;
  focused = false;
  private readonly attrs = new Map<string, string>();
  private readonly listeners = new Map<string, Set<Listener>>();

  constructor(tagName: string, doc: MockDocument, attrs: Record<string, string | boolean> = {}) {
    this.tagName = tagName.toUpperCase();
    this.ownerDocument = doc;
    for (const [k, v] of Object.entries(attrs)) {
      if (v === false) continue;
      if (k === "disabled" && v === true) {
        this.disabled = true;
        this.attrs.set("disabled", "");
      } else {
        this.attrs.set(k, v === true ? "" : v);
      }
    }
    doc.register(this);
  }

  get id(): string {
    return this.attrs.get("id") ?? "";
  }

  set id(val: string) {
    this.attrs.set("id", val);
    this.ownerDocument.register(this);
  }

  get hidden(): boolean {
    return this.attrs.has("hidden");
  }

  set hidden(val: boolean) {
    if (val) this.attrs.set("hidden", "");
    else this.attrs.delete("hidden");
  }

  get tabIndex(): number {
    return Number(this.attrs.get("tabindex") ?? -1);
  }

  set tabIndex(val: number) {
    this.attrs.set("tabindex", String(val));
  }

  append(...nodes: MockElement[]): void {
    for (const node of nodes) {
      node.parentElement = this;
      this.children.push(node);
    }
  }

  getAttribute(name: string): string | null {
    return this.attrs.has(name) ? (this.attrs.get(name) ?? "") : null;
  }

  setAttribute(name: string, value: string): void {
    this.attrs.set(name, value);
    if (name === "id") this.ownerDocument.register(this);
  }

  hasAttribute(name: string): boolean {
    return this.attrs.has(name);
  }

  removeAttribute(name: string): void {
    this.attrs.delete(name);
  }

  matches(selector: string): boolean {
    const trimmed = selector.trim();
    if (trimmed === "[data-tabs]") return this.attrs.has("data-tabs");
    const attrEq = /^\[([a-z0-9-]+)="([^"]+)"\]$/i.exec(trimmed);
    if (attrEq) return this.attrs.get(attrEq[1]!) === attrEq[2];
    const tagAttr = /^([a-z]+)\[([a-z0-9-]+)="([^"]+)"\]$/i.exec(trimmed);
    if (tagAttr) return this.tagName === tagAttr[1]!.toUpperCase() && this.attrs.get(tagAttr[2]!) === tagAttr[3];
    if (trimmed.startsWith("#")) return this.id === trimmed.slice(1);
    return this.tagName === trimmed.toUpperCase();
  }

  closest(selector: string): MockElement | null {
    let cur: MockElement | null = this;
    while (cur) {
      if (cur.matches(selector)) return cur;
      cur = cur.parentElement;
    }
    return null;
  }

  querySelectorAll(selector: string): MockElement[] {
    const out: MockElement[] = [];
    const visit = (node: MockElement): void => {
      for (const child of node.children) {
        if (child.matches(selector)) out.push(child);
        visit(child);
      }
    };
    visit(this);
    return out;
  }

  addEventListener(type: string, listener: Listener): void {
    let set = this.listeners.get(type);
    if (!set) {
      set = new Set();
      this.listeners.set(type, set);
    }
    set.add(listener);
  }

  removeEventListener(type: string, listener: Listener): void {
    this.listeners.get(type)?.delete(listener);
  }

  dispatch(type: string, event: Record<string, unknown> = {}): void {
    for (const listener of [...(this.listeners.get(type) ?? [])]) {
      listener(event);
    }
  }

  focus(): void {
    this.focused = true;
    this.ownerDocument.activeElement = this;
  }
}

class MockButtonElement extends MockElement {
  constructor(doc: MockDocument, attrs: Record<string, string | boolean> = {}) {
    super("button", doc, attrs);
  }
}

function createFixture(count = 3, initialSelected = 0) {
  const doc = new MockDocument();
  const root = new MockElement("div", doc, { "data-tabs": "" });
  const tablist = new MockElement("div", doc, { role: "tablist" });
  const tabs: MockButtonElement[] = [];
  const panels: MockElement[] = [];

  for (let i = 0; i < count; i++) {
    const selected = i === initialSelected;
    const tab = new MockButtonElement(doc, {
      id: `tab-${i}`,
      role: "tab",
      "aria-controls": `panel-${i}`,
      "aria-selected": String(selected),
      tabindex: selected ? "0" : "-1",
    });
    const panel = new MockElement("div", doc, {
      id: `panel-${i}`,
      role: "tabpanel",
      "aria-labelledby": `tab-${i}`,
      hidden: !selected,
    });
    tablist.append(tab);
    tabs.push(tab);
    panels.push(panel);
  }

  root.append(tablist, ...panels);
  return { doc, root, tablist, tabs, panels };
}

function pressKey(tab: MockElement, key: string) {
  const preventDefault = vi.fn();
  tab.dispatch("keydown", { key, preventDefault });
  return { preventDefault };
}

const origHtmlButton = (globalThis as Record<string, unknown>).HTMLButtonElement;

beforeAll(() => {
  (globalThis as Record<string, unknown>).HTMLButtonElement = MockButtonElement;
});

afterAll(() => {
  if (origHtmlButton === undefined) {
    delete (globalThis as Record<string, unknown>).HTMLButtonElement;
  } else {
    (globalThis as Record<string, unknown>).HTMLButtonElement = origHtmlButton;
  }
});

describe("tabs controller", () => {
  it("synchronizes initial aria-selected, tabindex, and native hidden state", () => {
    const { root, tabs, panels } = createFixture(3, 1);
    const ctrl = initTabs(root as unknown as HTMLElement);
    expect(ctrl).not.toBeNull();
    expect(ctrl!.currentIndex()).toBe(1);

    expect(tabs.map((t) => t.getAttribute("aria-selected"))).toEqual(["false", "true", "false"]);
    expect(tabs.map((t) => t.getAttribute("tabindex"))).toEqual(["-1", "0", "-1"]);
    expect(panels.map((p) => p.hidden)).toEqual([true, false, true]);
  });

  it("navigates with ArrowRight and ArrowLeft with wrap-around and moves focus", () => {
    const { doc, root, tabs, panels } = createFixture(3, 0);
    const ctrl = initTabs(root as unknown as HTMLElement)!;

    const r1 = pressKey(tabs[0]!, "ArrowRight");
    expect(r1.preventDefault).toHaveBeenCalledTimes(1);
    expect(ctrl.currentIndex()).toBe(1);
    expect(doc.activeElement).toBe(tabs[1]);
    expect(tabs.map((t) => t.getAttribute("aria-selected"))).toEqual(["false", "true", "false"]);
    expect(tabs.map((t) => t.getAttribute("tabindex"))).toEqual(["-1", "0", "-1"]);
    expect(panels.map((p) => p.hidden)).toEqual([true, false, true]);

    pressKey(tabs[1]!, "ArrowRight");
    expect(ctrl.currentIndex()).toBe(2);

    // Wraps from last tab to first
    pressKey(tabs[2]!, "ArrowRight");
    expect(ctrl.currentIndex()).toBe(0);
    expect(doc.activeElement).toBe(tabs[0]);

    // Wraps backwards from first tab to last
    const l1 = pressKey(tabs[0]!, "ArrowLeft");
    expect(l1.preventDefault).toHaveBeenCalledTimes(1);
    expect(ctrl.currentIndex()).toBe(2);
    expect(doc.activeElement).toBe(tabs[2]);
    expect(tabs[2]!.getAttribute("aria-selected")).toBe("true");
    expect(tabs[2]!.getAttribute("tabindex")).toBe("0");
    expect(panels[2]!.hidden).toBe(false);
    expect(panels[0]!.hidden).toBe(true);
  });

  it("jumps to first and last tab with Home and End", () => {
    const { doc, root, tabs, panels } = createFixture(4, 1);
    const ctrl = initTabs(root as unknown as HTMLElement)!;

    const endKey = pressKey(tabs[1]!, "End");
    expect(endKey.preventDefault).toHaveBeenCalledTimes(1);
    expect(ctrl.currentIndex()).toBe(3);
    expect(doc.activeElement).toBe(tabs[3]);
    expect(tabs[3]!.getAttribute("aria-selected")).toBe("true");
    expect(tabs[3]!.getAttribute("tabindex")).toBe("0");
    expect(panels[3]!.hidden).toBe(false);
    expect(panels[1]!.hidden).toBe(true);

    const homeKey = pressKey(tabs[3]!, "Home");
    expect(homeKey.preventDefault).toHaveBeenCalledTimes(1);
    expect(ctrl.currentIndex()).toBe(0);
    expect(doc.activeElement).toBe(tabs[0]);
    expect(tabs[0]!.getAttribute("aria-selected")).toBe("true");
    expect(tabs[0]!.getAttribute("tabindex")).toBe("0");
    expect(panels[0]!.hidden).toBe(false);
    expect(panels[3]!.hidden).toBe(true);
  });

  it("supports ArrowDown/ArrowUp, skips disabled tabs, handles clicks, and cleans up on destroy", () => {
    const { root, tabs, panels } = createFixture(3, 0);
    tabs[1]!.disabled = true;
    const onSelect = vi.fn();
    const ctrl = initTabs(root as unknown as HTMLElement, { onSelect })!;

    expect(onSelect).toHaveBeenCalledTimes(1);
    expect(onSelect.mock.calls[0]?.[0]).toMatchObject({ index: 0, userInitiated: false });

    // ArrowDown skips disabled tab-1 and lands on tab-2
    pressKey(tabs[0]!, "ArrowDown");
    expect(ctrl.currentIndex()).toBe(2);
    expect(panels[2]!.hidden).toBe(false);
    expect(onSelect).toHaveBeenLastCalledWith(expect.objectContaining({ index: 2, userInitiated: true }));

    // ArrowUp skips disabled tab-1 back to tab-0
    pressKey(tabs[2]!, "ArrowUp");
    expect(ctrl.currentIndex()).toBe(0);

    // Click activates tab-2
    tabs[2]!.dispatch("click");
    expect(ctrl.currentIndex()).toBe(2);
    expect(tabs[2]!.getAttribute("aria-selected")).toBe("true");

    // Unrelated keys do not change selection or prevent default
    const tabKey = pressKey(tabs[2]!, "Tab");
    expect(tabKey.preventDefault).not.toHaveBeenCalled();
    expect(ctrl.currentIndex()).toBe(2);

    // Destroy detaches listeners
    ctrl.destroy();
    tabs[0]!.dispatch("click");
    expect(ctrl.currentIndex()).toBe(2);
  });
});
