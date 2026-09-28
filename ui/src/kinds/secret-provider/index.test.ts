import { Types } from "cicada_client";
import { describe, expect, it } from "vitest";
import { labelsFor } from "@/lib/kind-modules";
import {
  allowedModes,
  type CreateSecretProviderValues,
  KIND_MODULES,
  kindLabel,
  kindValidators,
  MODE_DESCRIPTIONS,
  mappingPathInput,
  modeDescription,
  takesField,
  validateMappingPath,
} from ".";

const { Map, Path } = Types.SecretMappingMode;
const { Barbican, Cicada, Vault } = Types.SecretProviderKind;

describe("Cicada secret provider kind", () => {
  it("is registered", () => {
    expect(KIND_MODULES[Cicada]).toBeDefined();
    expect(kindLabel(Cicada)).toBe("Cicada");
  });

  it("takes Map mode mappings only", () => {
    expect(allowedModes(Cicada)).toEqual([Map]);
    expect(allowedModes(Vault)).toEqual([Map, Path]);
    expect(allowedModes(undefined)).toEqual([Map, Path]);
  });

  it("words the Map mode as a remote environment", () => {
    expect(modeDescription(Cicada, Map)).toMatch(/remote environment/);
    expect(modeDescription(Vault, Map)).toBe(MODE_DESCRIPTIONS[Map]);
    expect(modeDescription(undefined, Path)).toBe(MODE_DESCRIPTIONS[Path]);
  });

  it("takes no field (Vault only)", () => {
    expect(takesField(Cicada)).toBe(false);
    expect(takesField(Barbican)).toBe(false);
    expect(takesField(Vault)).toBe(true);
    // Unknown until a provider is selected.
    expect(takesField(undefined)).toBe(true);
  });

  it("maps a remote environment, by id or path", () => {
    expect(mappingPathInput(Cicada, Map).label).toBe("Remote Environment");
    expect(validateMappingPath("env_abc", Cicada, Map)).toBeNull();
    expect(validateMappingPath(" /app/prod/ ", Cicada, Map)).toBeNull();
    expect(validateMappingPath("", Cicada, Map)).toMatch(/remote environment/);
    expect(validateMappingPath("app/a+b", Cicada, Map)).toMatch(/'\+'/);
    expect(validateMappingPath("app/prod", Cicada, Path)).toMatch(
      /use Map mode/,
    );
  });

  it("follows the auth mode in its labels and validators", () => {
    const module = KIND_MODULES[Cicada];
    expect(labelsFor(module, "ApiKey").credentialId?.label).toBe("API Key");
    expect(labelsFor(module, "ApiKey").credential).toBe("API Secret");
    expect(labelsFor(module, "SigningKey").credentialId).toBeUndefined();
    expect(labelsFor(module, "SigningKey").credential).toMatch(/Signing Key/);

    const validators = kindValidators();
    const values = (over: Partial<CreateSecretProviderValues>) =>
      ({
        kind: Cicada,
        auth_mode: "ApiKey",
        ...over,
      }) as CreateSecretProviderValues;
    expect(validators.credential_id("", values({}))).toMatch(/K_…_K/);
    expect(validators.credential_id("K_a_K", values({}))).toBeNull();
    expect(
      validators.credential_id("", values({ auth_mode: "SigningKey" })),
    ).toBeNull();
    expect(validators.endpoint("http://cicada.test", values({}))).toBeNull();
    expect(validators.endpoint("file:///srv", values({}))).toMatch(/https/);
    // Vault's own rules stay (its credential id is optional).
    expect(validators.credential_id("", values({ kind: Vault }))).toBeNull();
  });
});
