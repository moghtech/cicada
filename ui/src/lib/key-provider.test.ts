import { Types } from "cicada_client";
import { describe, expect, it } from "vitest";
import { planKeyProviderSave } from "./key-provider";

const provider = (
  over: Partial<Types.KeyProviderRecord> = {},
): Types.KeyProviderRecord =>
  ({
    id: "keyprov-1",
    name: "ovh",
    kind: Types.KeyProviderKind.OvhKms,
    endpoint: "https://kms.example",
    token_path: "/run/token",
    credential_set: false,
    ...over,
  }) as unknown as Types.KeyProviderRecord;

describe("planKeyProviderSave", () => {
  it("sends an emptied stored path as the api's clear", () => {
    const plan = planKeyProviderSave(provider(), {
      token_path: "",
      certificate_path: "/run/cert.pem",
      certificate_key_path: "/run/cert.key",
    });
    expect(plan).toEqual({
      conflict: false,
      update: {
        id: "keyprov-1",
        token_path: "",
        certificate_path: "/run/cert.pem",
        certificate_key_path: "/run/cert.key",
      },
      moveKey: undefined,
    });
  });

  it("leaves out a blank path the provider never had", () => {
    const plan = planKeyProviderSave(provider({ token_path: undefined }), {
      certificate_path: "",
    });
    expect(plan).toEqual({
      conflict: false,
      update: undefined,
      moveKey: undefined,
    });
  });

  it("clears a path on its own, without new files", () => {
    const plan = planKeyProviderSave(
      provider({ certificate_path: "/run/cert.pem" }),
      { certificate_path: "" },
    );
    expect(plan.conflict).toBe(false);
    if (plan.conflict) return;
    expect(plan.update).toEqual({ id: "keyprov-1", certificate_path: "" });
  });

  it("refuses inline material together with new file paths", () => {
    expect(
      planKeyProviderSave(provider(), {
        credential: "secret",
        token_path: "/run/other",
      }),
    ).toEqual({ conflict: true });
  });

  it("sends inline material without touching the paths", () => {
    const plan = planKeyProviderSave(provider(), {
      credential: "secret",
      token_path: "",
      encryption_key: "enckey-1",
    });
    expect(plan.conflict).toBe(false);
    if (plan.conflict) return;
    expect(plan.update).toEqual({
      id: "keyprov-1",
      credential: "secret",
      certificate: undefined,
      certificate_key: undefined,
      encryption_key: "enckey-1",
    });
  });

  it("moves the stored credential when only the bootstrap key changes", () => {
    const plan = planKeyProviderSave(
      provider({ token_path: undefined, credential_set: true }),
      { encryption_key: "enckey-2" },
    );
    expect(plan).toEqual({
      conflict: false,
      update: undefined,
      moveKey: { id: "keyprov-1", encryption_key: "enckey-2" },
    });
  });

  it("sends other field changes on their own", () => {
    const plan = planKeyProviderSave(provider(), { name: "renamed" });
    expect(plan.conflict).toBe(false);
    if (plan.conflict) return;
    expect(plan.update).toEqual({ id: "keyprov-1", name: "renamed" });
  });
});
