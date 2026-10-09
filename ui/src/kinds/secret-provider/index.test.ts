import { Types } from "cicada_client";
import { describe, expect, it } from "vitest";
import { VAULT_LOCATION_ERROR } from "@/kinds/shared/connections";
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

describe("Vault mapping paths", () => {
  it("take a location under its mount", () => {
    expect(validateMappingPath("kv/app", Vault, Map)).toBeNull();
    expect(validateMappingPath(" /kv/app/ ", Vault, Map)).toBeNull();
    expect(validateMappingPath("secret/team/db", Vault, Path)).toBeNull();
    // Path mode may read names directly under the mount.
    expect(validateMappingPath("kv", Vault, Path)).toBeNull();
  });

  it("refuse what Core refuses, in its words", () => {
    // Core's cases (vault_mapping_paths_stay_under_their_mount).
    for (const path of [
      "kv/../../sys/policies/acl/admin",
      "../auth/token/lookup-self",
      "kv/./app",
      "kv//app",
      "kv/app%2f..",
      "kv/app?list=true",
      "kv/app#x",
      "kv\\..\\sys",
      "kv/a\tb",
      "kv/a\u007fb",
    ]) {
      for (const mode of [Map, Path]) {
        expect(validateMappingPath(path, Vault, mode), path).toBe(
          VAULT_LOCATION_ERROR,
        );
      }
    }
    expect(validateMappingPath("/", Vault, Path)).toMatch(/required/);
  });
});

describe("Vault mapping paths under a KV mount", () => {
  // Core's cases (vault_mapping_paths_under_a_configured_mount): the
  // path is the location under the provider's `kv_mount`.
  it("take a location under the mount", () => {
    expect(validateMappingPath("", Vault, Path, "teams/a")).toBeNull();
    expect(validateMappingPath("/", Vault, Path, "teams/a")).toBeNull();
    expect(validateMappingPath("app", Vault, Map, "teams/a")).toBeNull();
    expect(validateMappingPath("app/db", Vault, Path, "teams/a")).toBeNull();
  });

  it("refuse what Core refuses", () => {
    // The map is a secret at a location, even under a mount.
    expect(validateMappingPath("", Vault, Map, "teams/a")).toMatch(/required/);
    expect(validateMappingPath("app/../x", Vault, Path, "teams/a")).toBe(
      VAULT_LOCATION_ERROR,
    );
    expect(validateMappingPath("app?x", Vault, Map, "teams/a")).toBe(
      VAULT_LOCATION_ERROR,
    );
    // Without one, the path's first segment names the mount.
    expect(validateMappingPath("", Vault, Path)).toMatch(/required/);
    expect(validateMappingPath("app", Vault, Map)).toMatch(/full location/);
  });

  it("label the path as the location under the mount", () => {
    const path = mappingPathInput(Vault, Path, "teams/a");
    expect(path.required).toBe(false);
    expect(path.description).toMatch(/teams\/a/);
    expect(path.placeholder).not.toMatch(/mount/);
    expect(mappingPathInput(Vault, Map, "teams/a").required).toBe(true);
    expect(mappingPathInput(Vault, Path).required).toBe(true);
    expect(mappingPathInput(Vault, Path).placeholder).toMatch(/^mount\//);
  });
});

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
