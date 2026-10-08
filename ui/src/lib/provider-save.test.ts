import { describe, expect, it } from "vitest";
import { CREDENTIAL_ID_REENTRY_ERROR } from "./cicada";
import { ENDPOINT_REENTRY_ERROR } from "./endpoint-reentry";
import {
  connectionError,
  credentialMove,
  planConnection,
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
