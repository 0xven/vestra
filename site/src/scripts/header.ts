// Header navigation controller: focus-trapped mobile <dialog> menu and scroll hairline.
// Bundled by Astro (CSP: script-src 'self').

const FOCUSABLE_SELECTOR = [
  "a[href]",
  "button:not([disabled])",
  "input:not([disabled])",
  "select:not([disabled])",
  "textarea:not([disabled])",
  '[tabindex]:not([tabindex="-1"])',
].join(", ");

const wiredHeaders = new WeakSet<HTMLElement>();

function focusablesIn(container: HTMLElement): HTMLElement[] {
  return [...container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)].filter(
    (el) => !el.hidden && !el.closest("[hidden]"),
  );
}

export function initHeader(doc: Document = document): void {
  doc.documentElement.classList.add("js");

  const header = doc.querySelector<HTMLElement>(".site-header");
  if (!header || wiredHeaders.has(header)) return;
  wiredHeaders.add(header);

  const toggle = header.querySelector<HTMLButtonElement>(".nav-toggle");
  const nav = header.querySelector<HTMLElement>("#primary-nav");
  const dialog = header.querySelector<HTMLDialogElement>("dialog");
  const closeBtn = dialog?.querySelector<HTMLButtonElement>(".close-menu") ?? null;
  const parent = nav?.parentElement ?? null;

  const restore = (): void => {
    if (nav && parent && dialog && nav.parentElement === dialog) {
      parent.insertBefore(nav, dialog);
    }
    nav?.classList.remove("open");
    toggle?.setAttribute("aria-expanded", "false");
    doc.documentElement.classList.remove("menu-open");
  };

  const setOpen = (open: boolean): void => {
    if (!nav || !dialog) return;
    if (dialog.open === open) return;

    if (!open) {
      if (typeof dialog.close === "function") {
        dialog.close();
      } else {
        dialog.removeAttribute("open");
        restore();
      }
      toggle?.focus();
      return;
    }

    dialog.append(nav);
    nav.classList.add("open");
    toggle?.setAttribute("aria-expanded", "true");
    doc.documentElement.classList.add("menu-open");

    if (typeof dialog.showModal === "function") {
      dialog.showModal();
    } else {
      dialog.setAttribute("open", "");
    }
    (closeBtn ?? focusablesIn(dialog)[0])?.focus();
  };

  toggle?.addEventListener("click", () => setOpen(true));
  closeBtn?.addEventListener("click", () => setOpen(false));
  dialog?.addEventListener("close", restore);

  // Backdrop click closes the mobile menu without blocking clicks on dialog controls.
  dialog?.addEventListener("click", (event) => {
    if (event.target !== dialog) return;
    if (event.clientX === 0 && event.clientY === 0) return;
    setOpen(false);
  });

  // Escape and Tab focus trap inside the open mobile navigation dialog.
  dialog?.addEventListener("keydown", (event) => {
    if (!dialog.open) return;
    if (event.key === "Escape") {
      event.preventDefault();
      setOpen(false);
      return;
    }
    if (event.key !== "Tab") return;
    const focusables = focusablesIn(dialog);
    if (!focusables.length) return;
    const first = focusables[0]!;
    const last = focusables[focusables.length - 1]!;
    if (event.shiftKey && doc.activeElement === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && doc.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
  });

  // Same-page anchor links close the mobile menu after navigation.
  nav?.addEventListener("click", (event) => {
    if (event.target instanceof Element && event.target.closest("a")) {
      setOpen(false);
    }
  });

  if (typeof window !== "undefined") {
    if (typeof window.matchMedia === "function") {
      const desktopQuery = window.matchMedia("(min-width: 960px)");
      desktopQuery.addEventListener("change", (media) => {
        if (media.matches) setOpen(false);
      });
    }

    const onScroll = (): void => {
      header.classList.toggle("scrolled", window.scrollY > 8);
    };
    onScroll();
    window.addEventListener("scroll", onScroll, { passive: true });
  }
}

if (typeof document !== "undefined") {
  initHeader(document);
}
