import { describe, expect, it } from "vitest";
import { providerDraft } from "./provider-draft";

type Values = {
  name: string;
  kind: string;
  endpoint: string;
  auth_endpoint: string;
  credential_id: string;
  credential: string;
  certificate: string;
  token_path: string;
};

const EMPTY: Values = {
  name: "",
  kind: "Vault",
  endpoint: "",
  auth_endpoint: "",
  credential_id: "",
  credential: "",
  certificate: "",
  token_path: "",
};

const FIELDS = {
  keep: ["name", "kind", "token_path"],
  endpoints: ["endpoint", "auth_endpoint"],
  cicadaKind: "Cicada",
} as const;

const values = (over: Partial<Values>): Values => ({
  name: "kms",
  kind: "Vault",
  endpoint: "https://vault.test",
  auth_endpoint: "",
  credential_id: "",
  credential: "hvs.token",
  certificate: "-----BEGIN CERTIFICATE-----",
  token_path: "/run/secrets/vault",
  ...over,
});

describe("providerDraft", () => {
  it("keeps the listed fields and nothing else", () => {
    expect(providerDraft(values({}), EMPTY, FIELDS)).toEqual({
      ...EMPTY,
      name: "kms",
      kind: "Vault",
      endpoint: "https://vault.test",
      token_path: "/run/secrets/vault",
    });
  });

  it("keeps an endpoint without a credential in its url", () => {
    const draft = providerDraft(
      values({
        endpoint: "https://user:hvs.token@vault.test/v1",
        auth_endpoint: "https://admin:pw@keystone.test",
      }),
      EMPTY,
      FIELDS,
    );
    expect(draft.endpoint).toBe("https://vault.test/v1");
    expect(draft.auth_endpoint).toBe("https://keystone.test");
  });

  it.each([
    ["a Vault role id", "Vault", "4a1c2b3d-5e6f-7a8b-9c0d-1e2f3a4b5c6d"],
    ["a Vault token in the role id", "Vault", "hvs.CAESIJ0vaultToken"],
    ["a legacy Vault token", "Vault", "s.abcdefghijklmnopqrstuvwx"],
    [
      "a Barbican credential id",
      "Barbican",
      "a3f5e6c7d8b94c0e8f1a2b3c4d5e6f70",
    ],
    ["a Barbican secret in the id", "Barbican", "gAAAAABkBarbicanSecret"],
    ["a Cicada api secret", "Cicada", "S_secret_S"],
    ["a whole Cicada api key", "Cicada", "K_a_K:S_secret_S"],
    ["a private key", "Cicada", "-----BEGIN PRIVATE KEY-----"],
  ])("never keeps %s", (_, kind, credential_id) => {
    expect(
      providerDraft(values({ kind, credential_id }), EMPTY, FIELDS)
        .credential_id,
    ).toBe("");
  });

  it("keeps a Cicada api key id", () => {
    expect(
      providerDraft(
        values({ kind: "Cicada", credential_id: "K_remote_K" }),
        EMPTY,
        FIELDS,
      ).credential_id,
    ).toBe("K_remote_K");
  });
});
