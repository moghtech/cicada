import { Types } from "cicada_client";
import { describe, expect, it } from "vitest";
import { KIND_MODULES as KEY_PROVIDER_KINDS } from "@/kinds/key-provider";
import { KIND_MODULES as SECRET_PROVIDER_KINDS } from "@/kinds/secret-provider";
import {
  BARBICAN_CONNECTION_VALIDATORS,
  VAULT_CONNECTION_VALIDATORS,
} from "./connections";

/** The kinds both provider types connect to. */
const SHARED = ["Vault", "Barbican", "Cicada"] as const;

describe("provider connection endpoints", () => {
  const USERINFO = "https://user:secret@host.example.com";

  it("refuses a credential in a Vault or Barbican url", () => {
    expect(VAULT_CONNECTION_VALIDATORS.endpoint(USERINFO)).toMatch(
      /user or password/,
    );
    expect(BARBICAN_CONNECTION_VALIDATORS.endpoint(USERINFO)).toMatch(
      /user or password/,
    );
    expect(BARBICAN_CONNECTION_VALIDATORS.auth_endpoint(USERINFO)).toMatch(
      /user or password/,
    );
    expect(
      VAULT_CONNECTION_VALIDATORS.endpoint("https://host.example.com"),
    ).toBeNull();
  });

  it("refuses a credential in an OVH KMS url", () => {
    const validate = KEY_PROVIDER_KINDS[Types.KeyProviderKind.OvhKms].validate;
    expect(validate.endpoint?.(USERINFO, {} as never)).toMatch(
      /user or password/,
    );
  });
});

describe("provider connections", () => {
  it.each(SHARED)("connects a %s secret provider as a key provider", (kind) => {
    const secrets = SECRET_PROVIDER_KINDS[Types.SecretProviderKind[kind]];
    const keys = KEY_PROVIDER_KINDS[Types.KeyProviderKind[kind]];
    // One create form input set for both.
    expect(secrets.Fields).toBe(keys.Fields);
  });

  it.each(["Vault", "Barbican"] as const)(
    "labels and validates a %s connection once",
    (kind) => {
      const secrets = SECRET_PROVIDER_KINDS[Types.SecretProviderKind[kind]];
      const keys = KEY_PROVIDER_KINDS[Types.KeyProviderKind[kind]];
      expect(secrets.labels).toBe(keys.labels);
      const connection =
        kind === "Vault"
          ? VAULT_CONNECTION_VALIDATORS
          : BARBICAN_CONNECTION_VALIDATORS;
      for (const [field, validator] of Object.entries(connection)) {
        expect(secrets.validate[field]).toBe(validator);
        expect(keys.validate[field]).toBe(validator);
      }
    },
  );

  it("requires the Barbican connection's three parts", () => {
    expect(BARBICAN_CONNECTION_VALIDATORS.endpoint(" ")).toMatch(/required/);
    expect(BARBICAN_CONNECTION_VALIDATORS.auth_endpoint("")).toMatch(
      /Keystone auth endpoint is required/,
    );
    expect(BARBICAN_CONNECTION_VALIDATORS.credential_id("")).toMatch(
      /Application credential ID is required/,
    );
    expect(VAULT_CONNECTION_VALIDATORS.endpoint("https://vault")).toBeNull();
  });

  it("asks no application credential of a Barbican workload identity", () => {
    expect(
      BARBICAN_CONNECTION_VALIDATORS.credential_id("", {
        credential_source: "Identity",
      }),
    ).toBeNull();
    expect(
      BARBICAN_CONNECTION_VALIDATORS.credential_id("", {
        credential_source: "Database",
      }),
    ).toMatch(/required/);
  });

  it.each(SHARED)(
    "offers a %s workload identity to both provider types",
    (kind) => {
      const secrets = SECRET_PROVIDER_KINDS[Types.SecretProviderKind[kind]];
      const keys = KEY_PROVIDER_KINDS[Types.KeyProviderKind[kind]];
      expect(secrets.identity).toBeDefined();
      expect(secrets.identity).toBe(keys.identity);
      expect(secrets.validate.jwt_path).toBeDefined();
      expect(keys.validate.jwt_path).toBeDefined();
    },
  );

  it("offers none on OVH KMS", () => {
    expect(
      KEY_PROVIDER_KINDS[Types.KeyProviderKind.OvhKms].identity,
    ).toBeUndefined();
  });
});
