import { Types } from "cicada_client";
import { describe, expect, it } from "vitest";
import { ENDPOINT_REENTRY_ERROR } from "./endpoint-reentry";
import { planSecretProviderSave } from "./secret-provider";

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
