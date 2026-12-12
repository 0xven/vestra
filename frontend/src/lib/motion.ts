/**
 * Shared Motion variants (KLR-051). Still "subtle fades and state
 * transitions" per the original motion rule, just centralized instead of
 * hand-copied per file, and reused a bit more broadly.
 */

export const fadeUp = {
  hidden: { opacity: 0, y: 6 },
  show: { opacity: 1, y: 0, transition: { duration: 0.18, ease: "easeOut" } },
};

export const staggerList = {
  hidden: {},
  show: { transition: { staggerChildren: 0.03 } },
};

export const hoverLift = { y: -2, transition: { duration: 0.14, ease: "easeOut" } };
