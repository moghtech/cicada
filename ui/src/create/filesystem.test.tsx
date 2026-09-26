import { describe, expect, it, vi } from "vitest";
import { validateFilesystemName } from "./filesystem";

// The app entry (mounts the app and imports its styles).
vi.mock("@/main", () => ({ CICADA_BASE_URL: "http://cicada.test" }));
vi.mock("mogh_auth_client", async () => ({
  LOGIN_TOKENS: (await import("@/test/login-tokens")).fakeLoginTokens(),
}));

describe("validateFilesystemName", () => {
  // `+` and `&` split nothing a filesystem name appears in. A `=` or
  // a bare `*` stays legal too: mount specs take either as a name,
  // though a hook selects such a filesystem by its mountpoint.
  it.each(["app", "my-app.v2", "  padded  ", "c++", "a&b", "a=b", "*"])(
    "accepts %j",
    (name) => {
      expect(validateFilesystemName(name)).toBeNull();
    },
  );

  it.each([
    ["", "empty"],
    ["   ", "empty"],
    [".", "'.' or '..'"],
    ["..", "'.' or '..'"],
    ["app/config", "'/'"],
    ["a\0b", "NUL"],
    // The separators of mount specs, hook selectors and cicada paths.
    ["a,b", "','"],
    ["a|b", "'|'"],
    ["a;b", "';'"],
    ["a?b", "'?'"],
  ])("refuses %j", (name, fragment) => {
    const error = validateFilesystemName(name);
    expect(error).not.toBeNull();
    expect(error).toContain(fragment);
  });
});
