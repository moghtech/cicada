import { Types } from "cicada_client";
import { describe, expect, it } from "vitest";
import { CREDENTIAL_ID_REENTRY_ERROR } from "./cicada";
import { ENDPOINT_REENTRY_ERROR } from "./endpoint-reentry";
import { HOST_PATH_SUPER_ADMIN } from "./host-paths";
import {
  IDENTITY_CLEAR_NEEDS_CREDENTIAL,
  IDENTITY_CREDENTIAL_CONFLICT,
} from "./provider-save";
import { kindModule } from "@/kinds/filesystem-provider";
import {
  type FilesystemProviderConfig,
  MAX_POLL_INTERVAL_SECS,
  planFilesystemProviderSave as plan,
  pollIntervalError,
} from "./filesystem-provider";

/** The plan as the page makes it: with the provider's kind module. */
const planFilesystemProviderSave = (
  provider: Types.FilesystemProviderRecord,
  draft: Partial<FilesystemProviderConfig>,
  superAdmin: boolean,
) => plan(provider, draft, superAdmin, kindModule(provider.kind));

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

  it("refuses a credential in a git endpoint url", () => {
    const plan = planFilesystemProviderSave(
      provider(),
      { endpoint: "https://oauth2:glpat-x@git.other", credential: "glpat-x" },
      true,
    );
    expect(plan.error).toMatch(/user or password/);
    expect(plan.update).toBeUndefined();
  });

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

describe("planFilesystemProviderSave for Cicada providers", () => {
  const SIGNING_KEY =
    "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC";
  /** A Cicada provider in signing key mode, holding its key inline. */
  const cicada = (
    over: Partial<Types.FilesystemProviderRecord> = {},
  ): Types.FilesystemProviderRecord =>
    ({
      id: "fsprov-2",
      name: "remote",
      kind: Types.FilesystemProviderKind.Cicada,
      endpoint: "https://cicada.example",
      credential_set: true,
      ...over,
    }) as unknown as Types.FilesystemProviderRecord;

  it("refuses clearing the credential", () => {
    expect(
      planFilesystemProviderSave(cicada(), { clear_credential: true }, false)
        .error,
    ).toMatch(/always needs a credential/);
  });

  it.each([
    ["a local path", "/srv/cicada", /url/],
    ["a file url", "file:///srv/cicada", /never a local path/],
  ])("refuses %s even for a super admin", (_, endpoint, message) => {
    expect(
      planFilesystemProviderSave(
        cicada(),
        { endpoint, credential: SIGNING_KEY },
        true,
      ).error,
    ).toMatch(message);
  });

  it("needs the credential again for an auth mode switch", () => {
    expect(
      planFilesystemProviderSave(
        cicada(),
        { auth_mode: "ApiKey", credential_id: "K_a_K" },
        false,
      ).error,
    ).toBe(CREDENTIAL_ID_REENTRY_ERROR);
    const plan = planFilesystemProviderSave(
      cicada(),
      { auth_mode: "ApiKey", credential_id: "K_a_K", credential: "S_a_S" },
      false,
    );
    expect(plan.error).toBeUndefined();
    expect(plan.update).toEqual({
      id: "fsprov-2",
      credential_id: "K_a_K",
      credential: "S_a_S",
      encryption_key: undefined,
    });
  });

  it("clears the api key to switch to signing key auth", () => {
    const plan = planFilesystemProviderSave(
      cicada({ credential_id: "K_a_K" }),
      { auth_mode: "SigningKey", credential: SIGNING_KEY },
      false,
    );
    expect(plan.error).toBeUndefined();
    expect(plan.update).toMatchObject({ credential_id: "" });
  });

  it("checks the credential against the auth mode", () => {
    expect(
      planFilesystemProviderSave(cicada(), { credential: "S_a_S" }, false)
        .error,
    ).toMatch(/API key/);
  });

  it("moves to another https endpoint with the credential again", () => {
    const plan = planFilesystemProviderSave(
      cicada(),
      { endpoint: "https://cicada.other/", credential: SIGNING_KEY },
      false,
    );
    expect(plan.error).toBeUndefined();
    expect(plan.update).toMatchObject({ endpoint: "https://cicada.other/" });
  });

  it("accepts a plain http endpoint, like a secret provider", () => {
    const plan = planFilesystemProviderSave(
      cicada(),
      { endpoint: "http://cicada.internal", credential: SIGNING_KEY },
      false,
    );
    expect(plan.error).toBeUndefined();
    expect(plan.update).toMatchObject({ endpoint: "http://cicada.internal" });
  });

  it("keeps the git rules for a git provider", () => {
    expect(
      planFilesystemProviderSave(
        cicada({ kind: Types.FilesystemProviderKind.Git }),
        { endpoint: "file:///srv/git", credential: "pat" },
        true,
      ).error,
    ).toBeUndefined();
  });
});

describe("planFilesystemProviderSave for Cicada workload identities", () => {
  const PATH = "/var/run/secrets/tokens/cicada";
  const SIGNING_KEY =
    "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC";
  const cicada = (
    over: Partial<Types.FilesystemProviderRecord> = {},
  ): Types.FilesystemProviderRecord =>
    ({
      id: "fsprov-3",
      name: "remote",
      kind: Types.FilesystemProviderKind.Cicada,
      endpoint: "https://cicada.example",
      credential_set: false,
      jwt_path: PATH,
      ...over,
    }) as unknown as Types.FilesystemProviderRecord;

  it("switches a provider to a workload identity", () => {
    const plan = planFilesystemProviderSave(
      cicada({ jwt_path: undefined, credential_set: true }),
      { jwt_path: PATH },
      true,
    );
    expect(plan).toEqual({
      reentry: { required: false, satisfied: true },
      update: { id: "fsprov-3", jwt_path: PATH },
      moveKey: undefined,
    });
  });

  it("refuses an identity next to a credential, and a plain admin's", () => {
    expect(
      planFilesystemProviderSave(
        cicada({ jwt_path: undefined, credential_set: true }),
        { jwt_path: PATH, credential: SIGNING_KEY },
        true,
      ).error,
    ).toBe(IDENTITY_CREDENTIAL_CONFLICT);
    expect(
      planFilesystemProviderSave(
        cicada({ jwt_path: undefined, credential_set: true }),
        { jwt_path: PATH },
        false,
      ).error,
    ).toBe(HOST_PATH_SUPER_ADMIN);
  });

  it("clears the identity along with a credential, never on its own", () => {
    expect(
      planFilesystemProviderSave(cicada(), { jwt_path: "" }, false).error,
    ).toBe(IDENTITY_CLEAR_NEEDS_CREDENTIAL);
    expect(
      planFilesystemProviderSave(cicada(), { credential: SIGNING_KEY }, false)
        .update,
    ).toEqual({
      id: "fsprov-3",
      credential: SIGNING_KEY,
      encryption_key: undefined,
      jwt_path: "",
    });
    // Nor by clearing the credential: a remote Core always needs
    // one or the other.
    expect(
      planFilesystemProviderSave(cicada(), { clear_credential: true }, false)
        .error,
    ).toMatch(/always needs a credential or a workload identity/);
  });

  it("needs the token file path again for a new endpoint", () => {
    expect(
      planFilesystemProviderSave(
        cicada(),
        { endpoint: "https://cicada.other" },
        true,
      ).error,
    ).toBe(ENDPOINT_REENTRY_ERROR);
    expect(
      planFilesystemProviderSave(
        cicada(),
        { endpoint: "https://cicada.other", resend_credential_files: true },
        true,
      ).update,
    ).toEqual({
      id: "fsprov-3",
      endpoint: "https://cicada.other",
      jwt_path: PATH,
    });
  });
});
