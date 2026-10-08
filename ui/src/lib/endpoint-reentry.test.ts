import { describe, expect, it } from "vitest";
import {
  endpointChanged,
  endpointHasUserinfo,
  endpointReentry,
  endpointUserinfoError,
  endpointWithoutUserinfo,
  normalizeEndpoint,
} from "./endpoint-reentry";

describe("endpointHasUserinfo", () => {
  it.each([
    "https://oauth2:glpat-token@gitlab.com",
    "https://user@vault.example.com:8200",
    "  https://:secret@host  ",
    "https://@host",
    "http:user:pass@host",
  ])("finds the userinfo of %j, as Core does", (endpoint) => {
    expect(endpointHasUserinfo(endpoint)).toBe(true);
    expect(endpointUserinfoError(endpoint)).toMatch(/user or password/);
  });

  it.each([
    "https://gitlab.com",
    "https://gitlab.com/org/repo@v1",
    "https://host/path?user=a@b",
    "git@github.com:org/repo",
    "/srv/git",
    "",
    undefined,
  ])("takes %j", (endpoint) => {
    expect(endpointHasUserinfo(endpoint)).toBe(false);
    expect(endpointUserinfoError(endpoint)).toBeNull();
  });
});

describe("endpointWithoutUserinfo", () => {
  it("cuts the userinfo out, keeping the rest as typed", () => {
    expect(
      endpointWithoutUserinfo("https://oauth2:glpat-token@gitlab.com/Org"),
    ).toBe("https://gitlab.com/Org");
    expect(endpointWithoutUserinfo("https://a@b:c@host:8200")).toBe(
      "https://host:8200",
    );
  });

  it("drops what it can't cut", () => {
    expect(endpointWithoutUserinfo("http:user:pass@host")).toBe("");
  });

  it("keeps an endpoint without userinfo", () => {
    expect(endpointWithoutUserinfo("https://host/a@b")).toBe(
      "https://host/a@b",
    );
    expect(endpointWithoutUserinfo("")).toBe("");
  });
});

describe("normalizeEndpoint", () => {
  it("trims, and reads an empty input as no value", () => {
    expect(normalizeEndpoint("  https://a.test ")).toBe("https://a.test");
    expect(normalizeEndpoint("   ")).toBeUndefined();
    expect(normalizeEndpoint(undefined)).toBeUndefined();
  });

  it("drops trailing slashes only when asked (filesystem providers)", () => {
    expect(normalizeEndpoint("https://a.test/")).toBe("https://a.test/");
    expect(normalizeEndpoint("https://a.test// ", true)).toBe("https://a.test");
  });
});

describe("endpointChanged", () => {
  it("sees a different endpoint", () => {
    expect(endpointChanged("https://b.test", "https://a.test")).toBe(true);
    expect(endpointChanged("https://a.test", undefined)).toBe(true);
  });

  it.each([undefined, "", "  ", " https://a.test "])(
    "sees no change in %j",
    (draft) => {
      expect(endpointChanged(draft, "https://a.test")).toBe(false);
    },
  );

  it("compares filesystem endpoints without trailing slashes", () => {
    expect(endpointChanged("https://a.test/", "https://a.test", true)).toBe(
      false,
    );
    expect(endpointChanged("https://a.test/", "https://a.test")).toBe(true);
  });
});

describe("endpointReentry", () => {
  it("requires the credential for a changed endpoint holding one", () => {
    expect(
      endpointReentry({ changed: true, holdsCredential: true, resent: false }),
    ).toEqual({ required: true, satisfied: false });
    expect(
      endpointReentry({ changed: true, holdsCredential: true, resent: true }),
    ).toEqual({ required: true, satisfied: true });
  });

  it("requires the credential for a changed Cicada credential id", () => {
    expect(
      endpointReentry({
        changed: false,
        holdsCredential: true,
        resent: false,
        credentialIdChanged: true,
      }),
    ).toEqual({ required: true, satisfied: false, credentialIdChanged: true });
    expect(
      endpointReentry({
        changed: false,
        holdsCredential: false,
        resent: true,
        credentialIdChanged: true,
      }),
    ).toEqual({ required: true, satisfied: true, credentialIdChanged: true });
    // A moving endpoint is the reason given first (as on the server).
    expect(
      endpointReentry({
        changed: true,
        holdsCredential: true,
        resent: false,
        credentialIdChanged: true,
      }),
    ).toEqual({ required: true, satisfied: false });
  });

  it("requires nothing without a change or a stored credential", () => {
    for (const [changed, holdsCredential] of [
      [false, true],
      [true, false],
    ]) {
      expect(
        endpointReentry({ changed, holdsCredential, resent: false }),
      ).toEqual({ required: false, satisfied: true });
    }
  });
});
