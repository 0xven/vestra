// Runs in <head> before first paint. Loaded as a file because the CSP
// (script-src 'self') forbids inline scripts.
// 1. Marks the document as script-enabled, so the collapsed mobile nav
//    applies from the first frame (no layout shift).
// 2. Defaults to Dark Obsidian (:root) and applies a saved light theme or
//    reduced-motion preference before first paint.
document.documentElement.classList.add("js");
try {
  if (localStorage.getItem("vestra-motion") === "off") document.documentElement.dataset.motion = "off";
  var t = localStorage.getItem("vestra-theme");
  document.documentElement.setAttribute("data-theme", t === "light" ? "light" : "dark");
} catch (e) {}
