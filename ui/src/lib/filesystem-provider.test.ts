import { Types } from "cicada_client";
import { describe, expect, it } from "vitest";
import { ENDPOINT_REENTRY_ERROR } from "./endpoint-reentry";
import {
  MAX_POLL_INTERVAL_SECS,
  planFilesystemProviderSave,
  pollIntervalError,
} from "./filesystem-provider";

describe("pollIntervalError", () => {
  it.each(["", 0, "0", 300, "300", MAX_POLL_INTERVAL_SECS])(
    "accepts %j",
    (value) => {
      expect(pollIntervalError(value)).toBeNull();
    },
  );

  it("matches the server's 100 year bound", () => {
    expect(MAX_POLL_INTERVAL_SECS).toBe(100 * 365 * 24 * 60 * 60);
  });

  it("refuses an interval over 100 years", () => {
    expect(pollIntervalError(MAX_POLL_INTERVAL_SECS + 1)).toMatch(
      /at most 3153600000 seconds/,
    );
  });

  it.each([-1, "-5", 1.5, "abc"])("refuses %j", (value) => {
    expect(pollIntervalError(value)).toMatch(/whole number/);
  });
});

describe("planFilesystemProviderSave", () => {
  const provider = (
    over: Partial<Types.FilesystemProviderRecord> = {},
  ): Types.FilesystemProviderRecord =>
    ({
      id: "fsprov-1",
      name: "github",
      endpoint: "https://github.com",
      credential_set: true,
      ...over,
    }) as unknown as Types.FilesystemProviderRecord;

  it("refuses a new endpoint without the token", () => {
    const plan = planFilesystemProviderSave(
      provider(),
      { endpoint: "https://git.other" },
      false,
    );
    expect(plan.error).toBe(ENDPOINT_REENTRY_ERROR);
    expect(plan.update).toBeUndefined();
  });

  it("sees a trailing slash as the same endpoint", () => {
    const plan = planFilesystemProviderSave(
      provider(),
      { endpoint: "https://github.com/" },
      false,
    );
    expect(plan.error).toBeUndefined();
    expect(plan.reentry.required).toBe(false);
  });

  it("sends a new endpoint with the token again", () => {
    const plan = planFilesystemProviderSave(
      provider(),
      { endpoint: "https://git.other", credential: "pat" },
      false,
    );
    expect(plan.error).toBeUndefined();
    expect(plan.update).toEqual({
      id: "fsprov-1",
      endpoint: "https://git.other",
      credential: "pat",
      encryption_key: undefined,
    });
  });

  it("resends the stored token path", () => {
    const plan = planFilesystemProviderSave(
      provider({ credential_set: false, token_path: "/run/pat" }),
      { endpoint: "https://git.other", resend_credential_files: true },
      true,
    );
    expect(plan.error).toBeUndefined();
    expect(plan.update).toEqual({
      id: "fsprov-1",
      endpoint: "https://git.other",
      token_path: "/run/pat",
    });
  });

  it("clears the credential in the same request as a new endpoint", () => {
    // One request, applied or refused as a whole: a clear sent on
    // its own first would drop the token even when the endpoint
    // change is then refused.
    const plan = planFilesystemProviderSave(
      provider(),
      { endpoint: "https://git.other", clear_credential: true },
      false,
    );
    expect(plan).toEqual({
      reentry: { required: true, satisfied: true },
      update: {
        id: "fsprov-1",
        endpoint: "https://git.other",
        clear_credential: true,
      },
      moveKey: undefined,
    });
  });

  it("clears the token file path's credential with a new endpoint", () => {
    const plan = planFilesystemProviderSave(
      provider({ credential_set: false, token_path: "/run/pat" }),
      { endpoint: "https://git.other", clear_credential: true },
      false,
    );
    expect(plan.error).toBeUndefined();
    expect(plan.update).toEqual({
      id: "fsprov-1",
      endpoint: "https://git.other",
      clear_credential: true,
    });
  });

  it("clears without an endpoint change", () => {
    const plan = planFilesystemProviderSave(
      provider(),
      { clear_credential: true },
      false,
    );
    expect(plan.update).toEqual({ id: "fsprov-1", clear_credential: true });
  });

  it("lets a provider for public repositories move freely", () => {
    const plan = planFilesystemProviderSave(
      provider({ credential_set: false }),
      { endpoint: "https://git.other" },
      false,
    );
    expect(plan.error).toBeUndefined();
    expect(plan.update).toEqual({
      id: "fsprov-1",
      endpoint: "https://git.other",
    });
  });

  it("refuses more than one credential change", () => {
    const plan = planFilesystemProviderSave(
      provider(),
      { credential: "pat", clear_credential: true },
      false,
    );
    expect(plan.error).toMatch(/not more than one/);
  });

  it("refuses a local endpoint from a plain admin", () => {
    const plan = planFilesystemProviderSave(
      provider({ credential_set: false }),
      { endpoint: "/srv/git" },
      false,
    );
    expect(plan.error).toMatch(/super admin/);
  });

  it("moves the stored token when only the key changes", () => {
    const plan = planFilesystemProviderSave(
      provider(),
      { encryption_key: "enckey-2" },
      false,
    );
    expect(plan.update).toBeUndefined();
    expect(plan.moveKey).toEqual({
      id: "fsprov-1",
      encryption_key: "enckey-2",
    });
  });
});
