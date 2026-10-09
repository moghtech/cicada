import { Types } from "cicada_client";
import { describe, expect, it } from "vitest";
import { CREDENTIAL_ID_REENTRY_ERROR } from "./cicada";
import { ENDPOINT_REENTRY_ERROR } from "./endpoint-reentry";
import { planSecretProviderSave } from "./secret-provider";

const SIGNING_KEY =
  "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC";

const provider = (
  over: Partial<Types.SecretProviderRecord> = {},
): Types.SecretProviderRecord =>
  ({
    id: "secprov-1",
    name: "vault",
    kind: Types.SecretProviderKind.Vault,
    endpoint: "https://vault.example",
    credential_set: true,
    ...over,
  }) as unknown as Types.SecretProviderRecord;

describe("planSecretProviderSave", () => {
  it("refuses a credential in an endpoint url, before the re-entry rule", () => {
    const userinfo = "https://user:secret@vault.other";
    for (const draft of [
      { endpoint: userinfo, credential: "token" },
      { auth_endpoint: userinfo },
    ]) {
      const plan = planSecretProviderSave(
        provider({ kind: Types.SecretProviderKind.Barbican }),
        draft,
      );
      expect(plan.error).toMatch(/user or password/);
      expect(plan.update).toBeUndefined();
    }
  });

  it("sends plain field changes on their own", () => {
    expect(planSecretProviderSave(provider(), { cache_ttl_secs: 30 })).toEqual({
      reentry: { required: false, satisfied: true },
      update: { id: "secprov-1", cache_ttl_secs: 30 },
      moveKey: undefined,
    });
  });

  it("refuses a credential and a token path together", () => {
    const plan = planSecretProviderSave(provider(), {
      credential: "token",
      token_path: "/run/token",
    });
    expect(plan.error).toMatch(/not both/);
    expect(plan.update).toBeUndefined();
  });

  it("moves the stored credential when only the key changes", () => {
    const plan = planSecretProviderSave(provider(), {
      encryption_key: "enckey-2",
    });
    expect(plan.update).toBeUndefined();
    expect(plan.moveKey).toEqual({
      id: "secprov-1",
      encryption_key: "enckey-2",
    });
  });

  it("refuses a new endpoint without the credential", () => {
    const plan = planSecretProviderSave(provider(), {
      endpoint: "https://vault.other",
    });
    expect(plan.error).toBe(ENDPOINT_REENTRY_ERROR);
    expect(plan.reentry).toEqual({ required: true, satisfied: false });
    expect(plan.update).toBeUndefined();
  });

  it("sends a new endpoint with the credential again", () => {
    const plan = planSecretProviderSave(provider(), {
      endpoint: "https://vault.other",
      credential: "token",
      encryption_key: "enckey-1",
    });
    expect(plan.error).toBeUndefined();
    expect(plan.update).toEqual({
      id: "secprov-1",
      endpoint: "https://vault.other",
      credential: "token",
      encryption_key: "enckey-1",
    });
    expect(plan.moveKey).toBeUndefined();
  });

  it("resends the stored token path", () => {
    const onFile = provider({ credential_set: false, token_path: "/run/t" });
    expect(
      planSecretProviderSave(onFile, { endpoint: "https://vault.other" }).error,
    ).toBe(ENDPOINT_REENTRY_ERROR);
    const plan = planSecretProviderSave(onFile, {
      endpoint: "https://vault.other",
      resend_credential_files: true,
    });
    expect(plan.error).toBeUndefined();
    expect(plan.update).toEqual({
      id: "secprov-1",
      endpoint: "https://vault.other",
      token_path: "/run/t",
    });
  });

  it("lets a provider without a credential move freely", () => {
    const plan = planSecretProviderSave(provider({ credential_set: false }), {
      endpoint: "https://vault.other",
    });
    expect(plan.error).toBeUndefined();
    expect(plan.update).toEqual({
      id: "secprov-1",
      endpoint: "https://vault.other",
    });
  });

  it("guards a Barbican provider's Keystone auth endpoint too", () => {
    const barbican = provider({
      kind: Types.SecretProviderKind.Barbican,
      auth_endpoint: "https://keystone.example",
    });
    expect(
      planSecretProviderSave(barbican, {
        auth_endpoint: "https://keystone.other",
      }).error,
    ).toBe(ENDPOINT_REENTRY_ERROR);
    // Unchanged once trimmed.
    expect(
      planSecretProviderSave(barbican, {
        auth_endpoint: " https://keystone.example ",
      }).error,
    ).toBeUndefined();
  });
});

describe("planSecretProviderSave for Cicada providers", () => {
  /** A Cicada provider in api key mode, holding its secret inline. */
  const cicada = (over: Partial<Types.SecretProviderRecord> = {}) =>
    provider({
      kind: Types.SecretProviderKind.Cicada,
      endpoint: "https://cicada.example",
      credential_id: "K_a_K",
      ...over,
    });

  it("refuses an auth mode switch without the credential", () => {
    const plan = planSecretProviderSave(cicada(), { auth_mode: "SigningKey" });
    expect(plan.error).toBe(CREDENTIAL_ID_REENTRY_ERROR);
    expect(plan.reentry).toEqual({
      required: true,
      satisfied: false,
      credentialIdChanged: true,
    });
    expect(plan.update).toBeUndefined();
  });

  it("switches to signing key auth with the private key", () => {
    const plan = planSecretProviderSave(cicada(), {
      auth_mode: "SigningKey",
      // Left over from api key mode: hidden, never sent.
      credential_id: "K_b_K",
      credential: SIGNING_KEY,
    });
    expect(plan.error).toBeUndefined();
    expect(plan.update).toEqual({
      id: "secprov-1",
      credential_id: "",
      credential: SIGNING_KEY,
      encryption_key: undefined,
    });
  });

  it("switches to api key auth with the key and its secret", () => {
    const signing = cicada({ credential_id: undefined });
    expect(
      planSecretProviderSave(signing, { auth_mode: "ApiKey" }).error,
    ).toMatch(/Enter the remote API key/);
    const plan = planSecretProviderSave(signing, {
      auth_mode: "ApiKey",
      credential_id: " K_b_K ",
      credential: "S_b_S",
    });
    expect(plan.error).toBeUndefined();
    expect(plan.update).toEqual({
      id: "secprov-1",
      credential_id: "K_b_K",
      credential: "S_b_S",
      encryption_key: undefined,
    });
  });

  it("needs the secret again for another api key", () => {
    expect(
      planSecretProviderSave(cicada(), { credential_id: "K_b_K" }).error,
    ).toBe(CREDENTIAL_ID_REENTRY_ERROR);
    // The stored key sent back is no change.
    expect(
      planSecretProviderSave(cicada(), { credential_id: " K_a_K " }),
    ).toEqual({
      reentry: { required: false, satisfied: true },
      update: undefined,
      moveKey: undefined,
    });
  });

  it("resends the stored credential file for another api key", () => {
    const onFile = cicada({ credential_set: false, token_path: "/run/s" });
    const plan = planSecretProviderSave(onFile, {
      credential_id: "K_b_K",
      resend_credential_files: true,
    });
    expect(plan.error).toBeUndefined();
    expect(plan.update).toEqual({
      id: "secprov-1",
      credential_id: "K_b_K",
      token_path: "/run/s",
    });
  });

  it("checks the credential against the auth mode", () => {
    expect(
      planSecretProviderSave(cicada(), { credential: "K_a_K:S_a_S" }).error,
    ).toMatch(/goes in its own field/);
    expect(
      planSecretProviderSave(cicada({ credential_id: undefined }), {
        credential: "S_a_S",
      }).error,
    ).toMatch(/API key/);
    expect(
      planSecretProviderSave(cicada(), { credential: "S_new_S" }).update,
    ).toEqual({
      id: "secprov-1",
      credential: "S_new_S",
      encryption_key: undefined,
    });
  });

  it("refuses a bad api key", () => {
    expect(
      planSecretProviderSave(cicada(), {
        credential_id: "role-id",
        credential: "S_b_S",
      }).error,
    ).toMatch(/K_…_K/);
  });

  it("never sends an auth endpoint", () => {
    const plan = planSecretProviderSave(cicada(), {
      auth_endpoint: "https://keystone.example",
      cache_ttl_secs: 30,
    });
    expect(plan.update).toEqual({ id: "secprov-1", cache_ttl_secs: 30 });
  });

  it("asks for the credential as soon as api key auth is chosen", () => {
    const plan = planSecretProviderSave(cicada({ credential_id: undefined }), {
      auth_mode: "ApiKey",
    });
    expect(plan.reentry).toEqual({
      required: true,
      satisfied: false,
      credentialIdChanged: true,
    });
  });

  it.each([
    ["a local path", "/srv/cicada", /url/],
    ["a file url", "file:///srv/cicada", /https/],
    ["a query", "https://cicada.other/?q=1", /query/],
  ])("refuses an endpoint with %s", (_, endpoint, message) => {
    const plan = planSecretProviderSave(cicada(), {
      endpoint,
      credential: "S_b_S",
    });
    expect(plan.error).toMatch(message);
    expect(plan.update).toBeUndefined();
  });

  it("moves to a plain http endpoint with the credential again", () => {
    const plan = planSecretProviderSave(cicada(), {
      endpoint: "http://cicada.internal",
      credential: "S_b_S",
    });
    expect(plan.error).toBeUndefined();
    expect(plan.update).toMatchObject({ endpoint: "http://cicada.internal" });
  });

  it("still needs the credential for a new endpoint", () => {
    const plan = planSecretProviderSave(cicada(), {
      endpoint: "https://cicada.other",
    });
    expect(plan.error).toBe(ENDPOINT_REENTRY_ERROR);
  });
});

describe("planSecretProviderSave Vault settings", () => {
  it("sends them as drafted, an empty one as the api's clear", () => {
    expect(
      planSecretProviderSave(provider({ namespace: "admin" }), {
        namespace: "",
        kv_mount: "teams/a",
      }),
    ).toEqual({
      reentry: { required: false, satisfied: true },
      update: { id: "secprov-1", namespace: "", kv_mount: "teams/a" },
      moveKey: undefined,
    });
  });

  it("refuses one Core refuses, sending nothing", () => {
    const plan = planSecretProviderSave(provider(), { kv_mount: "teams/a/" });
    expect(plan.error).toBe(
      "Invalid Vault 'kv_mount': write it without surrounding slashes or whitespace",
    );
    expect(plan.update).toBeUndefined();
  });
});
