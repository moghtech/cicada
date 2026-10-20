import { Types } from "cicada_client";
import { describe, expect, it } from "vitest";
import { VAULT_LOCATION_ERROR } from "@/kinds/shared/connections";
import { credentialSourcesOf, labelsFor } from "@/lib/kind-modules";
import { KIND_SERVES } from "@/lib/provider";
import {
  allowedModes,
  type CreateProviderValues,
  KIND_MODULES,
  kindLabel,
  kindModule,
  kindValidators,
  MODE_DESCRIPTIONS,
  mappingPathInput,
  modeDescription,
  sourceLabels,
  takesField,
  validateMappingPath,
} from ".";

const { Map, Path } = Types.SecretMappingMode;
const { OvhKms, Barbican, Cicada, Vault, Git } = Types.ProviderKind;
const { EncryptionKeys, Secrets, Filesystems } = Types.ProviderResource;

describe("provider kinds", () => {
  it("registers every kind, labelled", () => {
    for (const kind of Object.values(Types.ProviderKind)) {
      expect(KIND_MODULES[kind]).toBeDefined();
      expect(KIND_MODULES[kind].description).toMatch(/\w/);
    }
    expect(kindLabel(OvhKms)).toBe("OVH KMS");
    expect(kindLabel(Vault)).toBe("Vault / OpenBao");
    expect(kindLabel(Cicada)).toBe("Cicada");
    expect(kindLabel(Git)).toBe("Git");
  });

  it("serves what Core derives from the kind", () => {
    expect(KIND_SERVES[OvhKms]).toEqual([EncryptionKeys]);
    expect(KIND_SERVES[Barbican]).toEqual([EncryptionKeys, Secrets]);
    expect(KIND_SERVES[Vault]).toEqual([EncryptionKeys, Secrets]);
    expect(KIND_SERVES[Cicada]).toEqual([EncryptionKeys, Secrets, Filesystems]);
    expect(KIND_SERVES[Git]).toEqual([Filesystems]);
  });

  it("offers the credential sources of each kind", () => {
    expect(credentialSourcesOf(KIND_MODULES[OvhKms])).toEqual([
      "Database",
      "File",
    ]);
    for (const kind of [Vault, Barbican, Cicada]) {
      expect(credentialSourcesOf(KIND_MODULES[kind])).toEqual([
        "Database",
        "File",
        "Identity",
      ]);
    }
    // A git host's public repositories need none; a remote Core
    // always needs a credential or a workload identity.
    expect(credentialSourcesOf(KIND_MODULES[Git])).toEqual([
      "None",
      "Database",
      "File",
    ]);
  });

  it("names the filesystem sources of the kinds serving them", () => {
    expect(KIND_MODULES[Git].source?.gitRef).toBe(true);
    expect(KIND_MODULES[Git].repositoryTest?.lists).toBe("refs");
    expect(KIND_MODULES[Cicada].source?.gitRef).toBe(false);
    expect(KIND_MODULES[Cicada].repositoryTest?.lists).toBe("connection");
    expect(KIND_MODULES[Vault].source).toBeUndefined();
    expect(KIND_MODULES[Vault].repositoryTest).toBeUndefined();
    // Git's while the kind is unknown.
    expect(sourceLabels(undefined)).toBe(KIND_MODULES[Git].source);
    expect(sourceLabels(Cicada).repo.label).toBe("Remote Filesystem");
    expect(kindModule(undefined)).toBe(KIND_MODULES[Git]);
  });

  it("validates each kind's own fields, gated on the kind", () => {
    const validators = kindValidators();
    const values = (over: Partial<CreateProviderValues>) =>
      ({
        kind: Vault,
        credential_source: "Database",
        auth_mode: "ApiKey",
        ...over,
      }) as CreateProviderValues;
    expect(validators.kms_id("", values({ kind: OvhKms }))).toMatch(
      /KMS ID is required/,
    );
    expect(validators.kms_id("", values({}))).toBeNull();
    expect(validators.credential("", values({}))).toMatch(/Token is required/);
    expect(validators.credential("", values({ kind: Git }))).toBe(
      "Credential is required",
    );
    expect(
      validators.credential(
        "",
        values({ kind: Git, credential_source: "None" }),
      ),
    ).toBeNull();
    expect(
      validators.token_path("", values({ credential_source: "File" })),
    ).toMatch(/file path is required/);
    // The endpoint is the form's own rule (see lib/provider).
    expect(validators.endpoint).toBeUndefined();
  });
});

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

describe("Cicada mappings", () => {
  it("take Map mode only", () => {
    expect(allowedModes(Cicada)).toEqual([Map]);
    expect(allowedModes(Vault)).toEqual([Map, Path]);
    expect(allowedModes(undefined)).toEqual([Map, Path]);
  });

  it("word the Map mode as a remote environment", () => {
    expect(modeDescription(Cicada, Map)).toMatch(/remote environment/);
    expect(modeDescription(Vault, Map)).toBe(MODE_DESCRIPTIONS[Map]);
    expect(modeDescription(undefined, Path)).toBe(MODE_DESCRIPTIONS[Path]);
  });

  it("take no field (Vault only)", () => {
    expect(takesField(Cicada)).toBe(false);
    expect(takesField(Barbican)).toBe(false);
    expect(takesField(Vault)).toBe(true);
    // Unknown until a provider is selected.
    expect(takesField(undefined)).toBe(true);
  });

  it("map a remote environment, by id or path", () => {
    expect(mappingPathInput(Cicada, Map).label).toBe("Remote Environment");
    expect(validateMappingPath("env_abc", Cicada, Map)).toBeNull();
    expect(validateMappingPath(" /app/prod/ ", Cicada, Map)).toBeNull();
    expect(validateMappingPath("", Cicada, Map)).toMatch(/remote environment/);
    expect(validateMappingPath("app/a+b", Cicada, Map)).toMatch(/'\+'/);
    expect(validateMappingPath("app/prod", Cicada, Path)).toMatch(
      /use Map mode/,
    );
  });
});

describe("Cicada auth modes", () => {
  it("follow the auth mode in the labels and validators", () => {
    const module = KIND_MODULES[Cicada];
    expect(labelsFor(module, "ApiKey").credentialId?.label).toBe("API Key");
    expect(labelsFor(module, "ApiKey").credential).toBe("API Secret");
    expect(labelsFor(module, "SigningKey").credentialId).toBeUndefined();
    expect(labelsFor(module, "SigningKey").credential).toMatch(/Signing Key/);

    const validators = kindValidators();
    const values = (over: Partial<CreateProviderValues>) =>
      ({
        kind: Cicada,
        auth_mode: "ApiKey",
        credential_source: "Database",
        ...over,
      }) as CreateProviderValues;
    expect(validators.credential_id("", values({}))).toMatch(/K_…_K/);
    expect(validators.credential_id("K_a_K", values({}))).toBeNull();
    expect(
      validators.credential_id("", values({ auth_mode: "SigningKey" })),
    ).toBeNull();
    expect(
      validators.credential_id("", values({ credential_source: "Identity" })),
    ).toBeNull();
    // The credential has the mode's form.
    expect(validators.credential("hvs.token", values({}))).toMatch(/S_…_S/);
    expect(validators.credential("S_a_S", values({}))).toBeNull();
    // Vault's own rules stay (its credential id is optional).
    expect(validators.credential_id("", values({ kind: Vault }))).toBeNull();
  });
});
