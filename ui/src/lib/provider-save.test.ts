import { describe, expect, it } from "vitest";
import { CREDENTIAL_ID_REENTRY_ERROR } from "./cicada";
import { ENDPOINT_REENTRY_ERROR } from "./endpoint-reentry";
import { HOST_PATH_SUPER_ADMIN } from "./host-paths";
import {
  connectionError,
  credentialMove,
  IDENTITY_CLEAR_NEEDS_CREDENTIAL,
  IDENTITY_CREDENTIAL_CONFLICT,
  identityCompanionsMissing,
  planConnection,
  planIdentity,
  reentryError,
} from "./provider-save";

const KEY_ID = "K_a_K";

describe("planConnection", () => {
  it("sees an endpoint change, and resends the files only then", () => {
    const plan = (endpoint: string, holdsCredential = true) =>
      planConnection({
        rest: { endpoint },
        stored: { endpoint: "https://vault.example" },
        cicada: false,
        authMode: undefined,
        holdsCredential,
        resendFiles: true,
      });
    expect(plan("https://vault.example")).toMatchObject({
      changed: false,
      resend: false,
    });
    expect(plan("https://vault.other")).toMatchObject({
      auth: undefined,
      changed: true,
      resend: true,
      credentialIdChanged: false,
    });
    // Nothing held, nothing to resend.
    expect(plan("https://vault.other", false).resend).toBe(false);
  });

  it("counts the auth endpoint where the kind takes one", () => {
    const plan = (authEndpoint: boolean) =>
      planConnection({
        rest: { auth_endpoint: "https://keystone.other" },
        stored: { endpoint: "https://kms", auth_endpoint: "https://keystone" },
        cicada: false,
        authMode: undefined,
        authEndpoint,
        holdsCredential: true,
        resendFiles: false,
      }).changed;
    expect(plan(true)).toBe(true);
    expect(plan(false)).toBe(false);
  });

  it("compares a filesystem endpoint without its trailing slash", () => {
    const plan = planConnection({
      rest: { endpoint: "https://github.com/" },
      stored: { endpoint: "https://github.com" },
      cicada: false,
      authMode: undefined,
      trailingSlash: true,
      holdsCredential: true,
      resendFiles: false,
    });
    expect(plan.changed).toBe(false);
  });

  it("rewrites a Cicada draft to send the plan's api key and no auth endpoint", () => {
    const rest = {
      endpoint: "https://cicada.example",
      auth_endpoint: "https://ignored",
      credential_id: ` ${KEY_ID} `,
    };
    const plan = planConnection({
      rest,
      stored: { endpoint: "https://cicada.example" },
      cicada: true,
      authMode: "ApiKey",
      holdsCredential: true,
      resendFiles: false,
    });
    expect(rest).toEqual({
      endpoint: "https://cicada.example",
      credential_id: KEY_ID,
    });
    expect(plan.credentialIdChanged).toBe(true);
    expect(plan.auth?.mode).toBe("ApiKey");
  });
});

describe("connectionError", () => {
  it("checks the kind's fields first, then the Cicada auth", () => {
    expect(connectionError({ fieldError: "bad endpoint" })).toBe(
      "bad endpoint",
    );
    expect(
      connectionError({
        auth: { mode: "ApiKey", changed: true, error: "bad key" },
      }),
    ).toBe("bad key");
    expect(connectionError({ fieldError: null })).toBeUndefined();
  });
});

describe("reentryError", () => {
  it("names what the save needs again", () => {
    expect(reentryError({ required: true, satisfied: false })).toBe(
      ENDPOINT_REENTRY_ERROR,
    );
    expect(
      reentryError({
        required: true,
        satisfied: false,
        credentialIdChanged: true,
      }),
    ).toBe(CREDENTIAL_ID_REENTRY_ERROR);
    expect(reentryError({ required: false, satisfied: true })).toBeUndefined();
  });
});

describe("credentialMove", () => {
  const provider = { id: "secprov-1", credential_set: true };

  it("moves a stored credential on a bootstrap key change alone", () => {
    expect(credentialMove(provider, "key-2", false)).toEqual({
      id: "secprov-1",
      encryption_key: "key-2",
    });
    expect(credentialMove(provider, "key-2", true)).toBeUndefined();
    expect(credentialMove(provider, undefined, false)).toBeUndefined();
    expect(
      credentialMove({ ...provider, credential_set: false }, "key-2", false),
    ).toBeUndefined();
  });
});

describe("planIdentity", () => {
  const PATH = "/var/run/secrets/tokens/cicada";
  const plan = (over: Partial<Parameters<typeof planIdentity>[0]>) =>
    planIdentity({
      stored: undefined,
      draft: undefined,
      credentialSent: false,
      resend: false,
      superAdmin: true,
      ...over,
    });

  it("leaves a provider without one alone", () => {
    expect(plan({})).toEqual({ on: false });
    expect(plan({ credentialSent: true })).toEqual({ on: false });
    // A blank draft on a provider without one is nothing.
    expect(plan({ draft: "" })).toEqual({ on: false });
  });

  it("sets a new path, a super admin's", () => {
    expect(plan({ draft: PATH })).toEqual({ on: true, jwt_path: PATH });
    expect(plan({ draft: PATH, superAdmin: false })).toEqual({
      on: true,
      error: HOST_PATH_SUPER_ADMIN,
    });
    // The stored path sent back by a plain admin is no change.
    expect(
      plan({ stored: PATH, draft: ` ${PATH} `, superAdmin: false }),
    ).toEqual({ on: true, jwt_path: ` ${PATH} ` });
  });

  it("refuses a path next to a credential", () => {
    expect(plan({ draft: PATH, credentialSent: true })).toEqual({
      on: true,
      error: IDENTITY_CREDENTIAL_CONFLICT,
    });
  });

  it("keeps the stored identity, resent for a new endpoint", () => {
    expect(plan({ stored: PATH })).toEqual({ on: true, jwt_path: undefined });
    expect(plan({ stored: PATH, resend: true })).toEqual({
      on: true,
      jwt_path: PATH,
    });
  });

  it("clears the stored identity with a credential, never without", () => {
    expect(plan({ stored: PATH, credentialSent: true })).toEqual({
      on: false,
      jwt_path: "",
    });
    expect(plan({ stored: PATH, draft: "", credentialSent: true })).toEqual({
      on: false,
      jwt_path: "",
    });
    expect(plan({ stored: PATH, draft: " " })).toEqual({
      on: false,
      error: IDENTITY_CLEAR_NEEDS_CREDENTIAL,
    });
    // Any admin may clear it.
    expect(
      plan({
        stored: PATH,
        draft: "",
        credentialSent: true,
        superAdmin: false,
      }),
    ).toEqual({ on: false, jwt_path: "" });
  });
});

describe("identityCompanionsMissing", () => {
  it("needs a Vault role, stored or drafted, not cleared", () => {
    expect(identityCompanionsMissing("Vault", {}, {})).toMatch(/needs 'role'/);
    expect(
      identityCompanionsMissing("Vault", { role: "r" }, {}),
    ).toBeUndefined();
    expect(
      identityCompanionsMissing("Vault", {}, { role: "r" }),
    ).toBeUndefined();
    expect(
      identityCompanionsMissing("Vault", { role: "r" }, { role: " " }),
    ).toMatch(/needs 'role'/);
  });

  it("needs a Barbican idp and project, and nothing of other kinds", () => {
    expect(
      identityCompanionsMissing("Barbican", { federation_idp: "k8s" }, {}),
    ).toMatch(/needs 'federation_idp' and 'project_id'/);
    expect(
      identityCompanionsMissing(
        "Barbican",
        { federation_idp: "k8s" },
        { project_id: "p" },
      ),
    ).toBeUndefined();
    expect(identityCompanionsMissing(undefined, {}, {})).toBeUndefined();
  });
});
