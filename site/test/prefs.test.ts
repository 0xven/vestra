import { expect, it } from "vitest";
import { readPref, writePref } from "../src/scripts/prefs";

it("keeps preferences optional when storage is unavailable", () => {
  const denied = () => {
    throw Error("denied");
  };
  expect(readPref(undefined, "theme")).toBeNull();
  expect(readPref({ getItem: denied }, "motion")).toBeNull();
  expect(() => writePref({ setItem: denied }, "theme", "dark")).not.toThrow();
});

it("round trips namespaced vestra preferences", () => {
  const values = new Map<string, string>();
  const store = {
    getItem: (key: string) => values.get(key) ?? null,
    setItem: (key: string, value: string) => {
      values.set(key, value);
    },
  };
  writePref(store, "motion", "off");
  expect(values.get("vestra-motion")).toBe("off");
  expect(readPref(store, "motion")).toBe("off");

  writePref(store, "theme", "light");
  expect(values.get("vestra-theme")).toBe("light");
  expect(readPref(store, "theme")).toBe("light");
});
