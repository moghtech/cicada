import { describe, expect, it } from "vitest";
import {
  endpointChanged,
  endpointReentry,
  normalizeEndpoint,
} from "./endpoint-reentry";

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
