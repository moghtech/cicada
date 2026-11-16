import { describe, expect, it } from "vitest";
import {
  BARBICAN_IDENTITY,
  CICADA_AUTH,
  CICADA_IDENTITY,
  VAULT_IDENTITY,
} from "@/kinds/shared/connections";
import {
  authModeOf,
  blockedHostSource,
  CREDENTIAL_SOURCE_DESCRIPTIONS,
  credentialModeOf,
  credentialSourcesOf,
  credentialValidators,
  identityValidators,
  type AnyCredentialSource,
} from "./kind-modules";

type Values = {
  kind: string;
  credential_source: AnyCredentialSource;
  auth_mode?: "ApiKey" | "SigningKey";
};

describe("credentialValidators", () => {
  const { credential, token_path } = credentialValidators<Values>((values) =>
    values.kind === "Cicada" ? CICADA_AUTH : undefined,
  );
  const values = (over: Partial<Values>): Values => ({
    kind: "Vault",
    credential_source: "Database",
    ...over,
  });

  it("requires an inline credential, in the auth mode's form", () => {
    expect(credential("", values({}))).toBe("Credential is required");
    expect(credential("hvs.token", values({}))).toBeNull();
    expect(credential("hvs.token", values({ kind: "Cicada" }))).toMatch(
      /S_…_S/,
    );
    expect(credential("S_a_S", values({ kind: "Cicada" }))).toBeNull();
    expect(
      credential("S_a_S", values({ kind: "Cicada", auth_mode: "SigningKey" })),
    ).toMatch(/looks like an API key/);
  });

  it("requires the file path of a file credential, nothing without one", () => {
    expect(token_path(" ", values({ credential_source: "File" }))).toBe(
      "Credential file path is required",
    );
    expect(
      token_path("/run/token", values({ credential_source: "File" })),
    ).toBeNull();
    expect(credential("", values({ credential_source: "File" }))).toBeNull();
    expect(credential("", values({ credential_source: "None" }))).toBeNull();
    expect(token_path("", values({ credential_source: "None" }))).toBeNull();
  });

  it("asks nothing of a workload identity", () => {
    expect(
      credential("", values({ credential_source: "Identity" })),
    ).toBeNull();
    expect(
      token_path("", values({ credential_source: "Identity" })),
    ).toBeNull();
  });
});

describe("identityValidators", () => {
  const values = (over: Partial<Values>): Values => ({
    kind: "Vault",
    credential_source: "Identity",
    ...over,
  });

  it("requires the token file path, and the kind's required companions", () => {
    const vault = identityValidators<Values>(VAULT_IDENTITY);
    expect(vault.jwt_path(" ", values({}))).toBe(
      "Workload identity token file path is required",
    );
    expect(vault.jwt_path("/run/token", values({}))).toBeNull();
    expect(vault.role("", values({}))).toBe(
      "Role is required with a workload identity",
    );
    expect(vault.role("cicada", values({}))).toBeNull();
    const barbican = identityValidators<Values>(BARBICAN_IDENTITY);
    expect(barbican.federation_idp("", values({}))).toMatch(/required/);
    expect(barbican.project_id("", values({}))).toMatch(/required/);
    // The protocol is optional (openid).
    expect(barbican.federation_protocol).toBeUndefined();
    expect(Object.keys(identityValidators(CICADA_IDENTITY))).toEqual([
      "jwt_path",
    ]);
  });

  it("asks nothing of any other source", () => {
    const vault = identityValidators<Values>(VAULT_IDENTITY);
    for (const credential_source of ["Database", "File", "None"] as const) {
      expect(vault.jwt_path("", values({ credential_source }))).toBeNull();
      expect(vault.role("", values({ credential_source }))).toBeNull();
    }
  });
});

describe("authModeOf", () => {
  it("reads the workload identity first, then the credential's auth mode", () => {
    expect(authModeOf("K_a_K", "/run/token")).toBe("Identity");
    expect(authModeOf(null, "/run/token")).toBe("Identity");
    expect(authModeOf("K_a_K", null)).toBe("ApiKey");
    expect(authModeOf("K_a_K")).toBe("ApiKey");
    expect(authModeOf(undefined, "")).toBe("SigningKey");
    expect(authModeOf(null)).toBe("SigningKey");
  });

  it("gives the mode a credential is entered in", () => {
    expect(credentialModeOf(" K_a_K ")).toBe("ApiKey");
    expect(credentialModeOf("")).toBe("SigningKey");
    expect(credentialModeOf(undefined)).toBe("SigningKey");
  });
});

describe("credential sources", () => {
  it("offers the identity on kinds taking one", () => {
    expect(credentialSourcesOf({ identity: VAULT_IDENTITY })).toEqual([
      "Database",
      "File",
      "Identity",
    ]);
    expect(credentialSourcesOf({})).toEqual(["Database", "File"]);
  });

  it("blocks the host sources of anyone but an admin", () => {
    expect(blockedHostSource("File", false)).toBe(true);
    expect(blockedHostSource("Identity", false)).toBe(true);
    expect(blockedHostSource("Database", false)).toBe(false);
    expect(blockedHostSource("None", false)).toBe(false);
    expect(blockedHostSource("Identity", true)).toBe(false);
  });
});

describe("CREDENTIAL_SOURCE_DESCRIPTIONS", () => {
  // UI descriptions name the thing in one short sentence; the rules
  // (the bootstrap key's posture, the token read on use) are the
  // docs'.
  it.each(Object.entries(CREDENTIAL_SOURCE_DESCRIPTIONS))(
    "describes %s in one short sentence",
    (_, description) => {
      expect(description).toMatch(/^[^.:;]+\.$/);
      expect(description.length).toBeLessThanOrEqual(60);
    },
  );
});
