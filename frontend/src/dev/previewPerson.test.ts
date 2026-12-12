import { describe, expect, it } from "vitest";
import { FAKE_AUDITOR, FAKE_USERS } from "../test/fakeApi";
import { resolvePreviewPerson } from "./previewPerson";

const people = [...FAKE_USERS, FAKE_AUDITOR];

describe("resolvePreviewPerson", () => {
  it.each([
    ["admin", "venkatesh"],
    ["approver", "alex-kennedy"],
    ["owner", "priya-raman"],
    ["employee", "ben-aldridge"],
    ["auditor", "quinn-auditor"],
  ])("maps the role %s to the sample person holding it", (role, id) => {
    expect(resolvePreviewPerson(role, people)).toBe(id);
  });

  it("accepts a sample user id directly, ignoring case and spaces", () => {
    expect(resolvePreviewPerson("priya-raman", people)).toBe("priya-raman");
    expect(resolvePreviewPerson(" Quinn-Auditor ", people)).toBe("quinn-auditor");
    expect(resolvePreviewPerson("Employee", people)).toBe("ben-aldridge");
  });

  it("falls back to the admin for an unknown value", () => {
    expect(resolvePreviewPerson("superuser", people)).toBe("venkatesh");
    expect(resolvePreviewPerson("maya-ortiz", people)).toBe("venkatesh");
  });

  it("falls back to the admin when no value is given", () => {
    expect(resolvePreviewPerson(null, people)).toBe("venkatesh");
    expect(resolvePreviewPerson(undefined, people)).toBe("venkatesh");
    expect(resolvePreviewPerson("", people)).toBe("venkatesh");
  });

  it("returns null only when there is nobody to act as", () => {
    expect(resolvePreviewPerson("admin", [])).toBeNull();
  });
});
