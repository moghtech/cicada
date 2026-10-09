import { describe, expect, it } from "vitest";
import { CICADA_AUTH } from "@/kinds/shared/connections";
import { credentialValidators, type AnyCredentialSource } from "./kind-modules";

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
});
