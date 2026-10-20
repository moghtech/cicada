import { Types } from "cicada_client";
import { describe, expect, it } from "vitest";
import { KIND_MODULES } from "@/kinds/provider";
import { endpointError } from "@/lib/provider";
import {
  BARBICAN_CONNECTION_VALIDATORS,
  BARBICAN_IDENTITY,
  BarbicanConnectionFields,
  CICADA_IDENTITY,
  VAULT_CONNECTION_VALIDATORS,
  VAULT_IDENTITY,
  VaultConnectionFields,
} from "./connections";

const { OvhKms, Barbican, Cicada, Vault, Git } = Types.ProviderKind;

describe("provider connection endpoints", () => {
  const USERINFO = "https://user:secret@host.example.com";

  it.each(Object.values(Types.ProviderKind))(
    "refuses a credential in a %s url",
    (kind) => {
      expect(endpointError(kind, USERINFO, true)).toMatch(/user or password/);
    },
  );

  it("refuses a credential in a Barbican Keystone url", () => {
    expect(BARBICAN_CONNECTION_VALIDATORS.auth_endpoint(USERINFO)).toMatch(
      /user or password/,
    );
    expect(endpointError(Vault, "https://host.example.com", false)).toBeNull();
  });

  it("requires the Barbican connection's three parts", () => {
    expect(endpointError(Barbican, " ", false)).toMatch(/required/);
    expect(BARBICAN_CONNECTION_VALIDATORS.auth_endpoint("")).toMatch(
      /Keystone auth endpoint is required/,
    );
    expect(BARBICAN_CONNECTION_VALIDATORS.credential_id("")).toMatch(
      /Application credential ID is required/,
    );
    expect(endpointError(Vault, "https://vault", false)).toBeNull();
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
});

describe("provider connections", () => {
  it("connects Vault and Barbican through the shared inputs and checks", () => {
    expect(KIND_MODULES[Vault].Fields).toBe(VaultConnectionFields);
    expect(KIND_MODULES[Barbican].Fields).toBe(BarbicanConnectionFields);
    for (const [field, validator] of Object.entries(
      VAULT_CONNECTION_VALIDATORS,
    )) {
      expect(KIND_MODULES[Vault].validate[field]).toBe(validator);
    }
    for (const [field, validator] of Object.entries(
      BARBICAN_CONNECTION_VALIDATORS,
    )) {
      expect(KIND_MODULES[Barbican].validate[field]).toBe(validator);
    }
  });

  it("offers a workload identity on Vault, Barbican and Cicada", () => {
    expect(KIND_MODULES[Vault].identity).toBe(VAULT_IDENTITY);
    expect(KIND_MODULES[Barbican].identity).toBe(BARBICAN_IDENTITY);
    expect(KIND_MODULES[Cicada].identity).toBe(CICADA_IDENTITY);
    for (const kind of [Vault, Barbican, Cicada]) {
      expect(KIND_MODULES[kind].validate.jwt_path).toBeDefined();
    }
  });

  it("offers none on OVH KMS and Git", () => {
    expect(KIND_MODULES[OvhKms].identity).toBeUndefined();
    expect(KIND_MODULES[Git].identity).toBeUndefined();
    expect(KIND_MODULES[OvhKms].validate.jwt_path).toBeUndefined();
    expect(KIND_MODULES[Git].validate.jwt_path).toBeUndefined();
  });
});
