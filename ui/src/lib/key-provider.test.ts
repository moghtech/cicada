import { Types } from "cicada_client";
import { describe, expect, it } from "vitest";
import { CREDENTIAL_ID_REENTRY_ERROR } from "./cicada";
import { ENDPOINT_REENTRY_ERROR } from "./endpoint-reentry";
import { HOST_PATH_SUPER_ADMIN } from "./host-paths";
import {
  appKeyLoadChain,
  KEY_PROVIDER_CREDENTIAL_CONFLICT,
  keyProviderHoldsCredential,
  kmsHttpWarning,
  missingPathsMessage,
  planKeyProviderSave,
} from "./key-provider";
import {
  OVH_CLIENT_ID_WITH_CERTIFICATE,
  OVH_TOKEN_ENDPOINT_NEEDS_CLIENT_ID,
} from "./ovh-kms";
import {
  IDENTITY_CLEAR_NEEDS_CREDENTIAL,
  IDENTITY_CREDENTIAL_CONFLICT,
} from "./provider-save";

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

/** Nothing refused, nothing to re-enter. */
const NO_REENTRY = { required: false, satisfied: true };

describe("planKeyProviderSave", () => {
  it("refuses a credential in the endpoint url", () => {
    const plan = planKeyProviderSave(provider(), {
      endpoint: "https://user:secret@kms.other",
      credential: "token",
    });
    expect(plan.error).toMatch(/user or password/);
    expect(plan.update).toBeUndefined();
  });

  it("sends an emptied stored path as the api's clear", () => {
    const plan = planKeyProviderSave(provider(), {
      token_path: "",
      certificate_path: "/run/cert.pem",
      certificate_key_path: "/run/cert.key",
    });
    expect(plan).toEqual({
      reentry: NO_REENTRY,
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
      reentry: NO_REENTRY,
      update: undefined,
      moveKey: undefined,
    });
  });

  it("clears a path on its own, without new files", () => {
    const plan = planKeyProviderSave(
      provider({ certificate_path: "/run/cert.pem" }),
      { certificate_path: "" },
    );
    expect(plan.error).toBeUndefined();
    expect(plan.update).toEqual({ id: "keyprov-1", certificate_path: "" });
  });

  it("refuses inline material together with new file paths", () => {
    const plan = planKeyProviderSave(provider(), {
      credential: "secret",
      token_path: "/run/other",
    });
    expect(plan.error).toBe(KEY_PROVIDER_CREDENTIAL_CONFLICT);
    expect(plan.update).toBeUndefined();
  });

  it("sends inline material without touching the paths", () => {
    const plan = planKeyProviderSave(provider(), {
      credential: "secret",
      token_path: "",
      encryption_key: "enckey-1",
    });
    expect(plan.error).toBeUndefined();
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
      reentry: NO_REENTRY,
      update: undefined,
      moveKey: { id: "keyprov-1", encryption_key: "enckey-2" },
    });
  });

  it("sends other field changes on their own", () => {
    const plan = planKeyProviderSave(provider(), { name: "renamed" });
    expect(plan.error).toBeUndefined();
    expect(plan.update).toEqual({ id: "keyprov-1", name: "renamed" });
  });
});

describe("planKeyProviderSave endpoint changes", () => {
  const INLINE = provider({ token_path: undefined, credential_set: true });

  it("refuses a new endpoint without the credential", () => {
    const plan = planKeyProviderSave(INLINE, {
      endpoint: "https://kms.other",
    });
    expect(plan.error).toBe(ENDPOINT_REENTRY_ERROR);
    expect(plan.reentry).toEqual({ required: true, satisfied: false });
    expect(plan.update).toBeUndefined();
  });

  it("refuses a new endpoint on a provider reading credential files", () => {
    const plan = planKeyProviderSave(provider(), {
      endpoint: "https://kms.other",
    });
    expect(plan.error).toBe(ENDPOINT_REENTRY_ERROR);
  });

  it("compares the endpoint as the server does", () => {
    // Whitespace around the stored value, or an emptied input, is
    // no change.
    for (const endpoint of ["  https://kms.example ", "", "   "]) {
      const plan = planKeyProviderSave(INLINE, { endpoint });
      expect(plan.error).toBeUndefined();
      expect(plan.reentry.required).toBe(false);
    }
  });

  it("lets a provider without a credential move freely", () => {
    const plan = planKeyProviderSave(
      provider({ token_path: undefined, credential_set: false }),
      { endpoint: "https://kms.other" },
    );
    expect(plan.error).toBeUndefined();
    expect(plan.update).toEqual({
      id: "keyprov-1",
      endpoint: "https://kms.other",
    });
  });

  it("sends only the OVH KMS parts entered with a new endpoint", () => {
    const plan = planKeyProviderSave(INLINE, {
      endpoint: "https://kms.other",
      credential: "new-token",
    });
    expect(plan.error).toBeUndefined();
    expect(plan.reentry).toEqual({ required: true, satisfied: true });
    // The stored certificate is cleared, not merged and sent on.
    expect(plan.update).toEqual({
      id: "keyprov-1",
      endpoint: "https://kms.other",
      credential: "new-token",
      certificate: "",
      certificate_key: undefined,
      encryption_key: undefined,
    });
  });

  it("takes a certificate alone as the OVH KMS credential", () => {
    const plan = planKeyProviderSave(INLINE, {
      endpoint: "https://kms.other",
      certificate: "PEM",
    });
    expect(plan.error).toBeUndefined();
    expect(plan.update).toMatchObject({ credential: "", certificate: "PEM" });
  });

  it("does not take a certificate key alone", () => {
    const plan = planKeyProviderSave(INLINE, {
      endpoint: "https://kms.other",
      certificate_key: "KEY",
    });
    expect(plan.error).toBe(ENDPOINT_REENTRY_ERROR);
  });

  it("resends the stored credential file paths", () => {
    const plan = planKeyProviderSave(
      provider({
        certificate_path: "/run/cert.pem",
        certificate_key_path: "/run/cert.key",
      }),
      { endpoint: "https://kms.other", resend_credential_files: true },
    );
    expect(plan.error).toBeUndefined();
    expect(plan.update).toEqual({
      id: "keyprov-1",
      endpoint: "https://kms.other",
      token_path: "/run/token",
      certificate_path: "/run/cert.pem",
      certificate_key_path: "/run/cert.key",
    });
  });

  it("takes new credential file paths", () => {
    const plan = planKeyProviderSave(INLINE, {
      endpoint: "https://kms.other",
      token_path: "/run/new-token",
    });
    expect(plan.error).toBeUndefined();
    expect(plan.update).toMatchObject({ token_path: "/run/new-token" });
  });

  describe("new file paths leaving a stored path behind", () => {
    // Core's rule: a file re-entry sets or clears every stored path,
    // or a path left out would still be read for the new endpoint.
    const CERT_FILES = provider({
      token_path: undefined,
      certificate_path: "/a.pem",
      certificate_key_path: "/a.key",
    });

    it("refuses a new certificate path next to the stored key path", () => {
      const plan = planKeyProviderSave(CERT_FILES, {
        endpoint: "https://kms.other",
        certificate_path: "/b.pem",
      });
      expect(plan.reentry).toEqual({ required: true, satisfied: false });
      expect(plan.missingPaths).toEqual(["certificate_key_path"]);
      expect(plan.error).toBe(
        missingPathsMessage(CERT_FILES, ["certificate_key_path"]),
      );
      expect(plan.error).toMatch(
        /set or clear the Certificate Key File Path \(\/a\.key\) too/,
      );
      expect(plan.update).toBeUndefined();
    });

    it("refuses a new token path next to a stored certificate path", () => {
      const both = provider({ certificate_path: "/a.pem" });
      const plan = planKeyProviderSave(both, {
        endpoint: "https://kms.other",
        token_path: "/run/new-token",
      });
      expect(plan.missingPaths).toEqual(["certificate_path"]);
      expect(plan.error).toMatch(/the Certificate File Path \(\/a\.pem\)/);
    });

    it("names every path left behind", () => {
      const all = provider({
        certificate_path: "/a.pem",
        certificate_key_path: "/a.key",
      });
      const plan = planKeyProviderSave(all, {
        endpoint: "https://kms.other",
        token_path: "/run/new-token",
      });
      expect(plan.missingPaths).toEqual([
        "certificate_path",
        "certificate_key_path",
      ]);
      expect(plan.error).toMatch(
        /the Certificate File Path \(\/a\.pem\) and the Certificate Key File Path \(\/a\.key\) too/,
      );
    });

    it("takes the stored key path cleared", () => {
      const plan = planKeyProviderSave(CERT_FILES, {
        endpoint: "https://kms.other",
        certificate_path: "/b.pem",
        certificate_key_path: "",
      });
      expect(plan.error).toBeUndefined();
      expect(plan.missingPaths).toBeUndefined();
      expect(plan.update).toEqual({
        id: "keyprov-1",
        endpoint: "https://kms.other",
        token_path: undefined,
        certificate_path: "/b.pem",
        certificate_key_path: "",
      });
    });

    it("takes the stored key path set again", () => {
      const plan = planKeyProviderSave(CERT_FILES, {
        endpoint: "https://kms.other",
        certificate_path: "/b.pem",
        certificate_key_path: "/b.key",
      });
      expect(plan.error).toBeUndefined();
      expect(plan.update).toMatchObject({
        certificate_path: "/b.pem",
        certificate_key_path: "/b.key",
      });
    });

    it("does not take a blank path as a new one", () => {
      // The server trims a blank path to the clear: not a re-entry.
      const plan = planKeyProviderSave(provider(), {
        endpoint: "https://kms.other",
        token_path: "   ",
      });
      expect(plan.error).toBe(ENDPOINT_REENTRY_ERROR);
    });

    it("leaves nothing behind without an endpoint change", () => {
      const plan = planKeyProviderSave(CERT_FILES, {
        certificate_path: "/b.pem",
      });
      expect(plan.error).toBeUndefined();
      expect(plan.missingPaths).toBeUndefined();
      expect(plan.update).toMatchObject({ certificate_path: "/b.pem" });
    });
  });

  it("ignores a leftover resend without an endpoint change", () => {
    const plan = planKeyProviderSave(provider(), {
      name: "renamed",
      resend_credential_files: true,
    });
    expect(plan.update).toEqual({ id: "keyprov-1", name: "renamed" });
  });

  it("refuses resending files next to inline material", () => {
    const plan = planKeyProviderSave(provider(), {
      endpoint: "https://kms.other",
      resend_credential_files: true,
      credential: "secret",
    });
    expect(plan.error).toBe(KEY_PROVIDER_CREDENTIAL_CONFLICT);
  });

  it("guards a Barbican provider's Keystone auth endpoint too", () => {
    const barbican = provider({
      kind: Types.KeyProviderKind.Barbican,
      token_path: undefined,
      credential_set: true,
      auth_endpoint: "https://keystone.example",
    });
    expect(
      planKeyProviderSave(barbican, {
        auth_endpoint: "https://keystone.other",
      }).error,
    ).toBe(ENDPOINT_REENTRY_ERROR);
    const plan = planKeyProviderSave(barbican, {
      auth_endpoint: "https://keystone.other",
      credential: "app-secret",
    });
    expect(plan.error).toBeUndefined();
    // Not OVH KMS: no certificate to clear.
    expect(plan.update).toEqual({
      id: "keyprov-1",
      auth_endpoint: "https://keystone.other",
      credential: "app-secret",
      certificate: undefined,
      certificate_key: undefined,
      encryption_key: undefined,
    });
  });
});

describe("planKeyProviderSave for Cicada providers", () => {
  const SIGNING_KEY =
    "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC";

  /** A Cicada provider in api key mode, holding its secret inline. */
  const cicada = (over: Partial<Types.KeyProviderRecord> = {}) =>
    provider({
      kind: Types.KeyProviderKind.Cicada,
      endpoint: "https://cicada.example",
      credential_id: "K_a_K",
      token_path: undefined,
      credential_set: true,
      ...over,
    });

  it("refuses an auth mode switch without the credential", () => {
    const plan = planKeyProviderSave(cicada(), { auth_mode: "SigningKey" });
    expect(plan.error).toBe(CREDENTIAL_ID_REENTRY_ERROR);
    expect(plan.reentry).toEqual({
      required: true,
      satisfied: false,
      credentialIdChanged: true,
    });
    expect(plan.update).toBeUndefined();
  });

  it("switches to signing key auth with the private key", () => {
    const plan = planKeyProviderSave(cicada(), {
      auth_mode: "SigningKey",
      credential: SIGNING_KEY,
    });
    expect(plan.error).toBeUndefined();
    expect(plan.update).toEqual({
      id: "keyprov-1",
      credential_id: "",
      credential: SIGNING_KEY,
      certificate: undefined,
      certificate_key: undefined,
      encryption_key: undefined,
    });
  });

  it("needs the secret again for another api key", () => {
    expect(
      planKeyProviderSave(cicada(), { credential_id: "K_b_K" }).error,
    ).toBe(CREDENTIAL_ID_REENTRY_ERROR);
    // The stored key sent back is no change.
    expect(planKeyProviderSave(cicada(), { credential_id: " K_a_K " })).toEqual(
      {
        reentry: { required: false, satisfied: true },
        update: undefined,
        moveKey: undefined,
      },
    );
  });

  it("resends the stored credential file for another api key", () => {
    const onFile = cicada({ credential_set: false, token_path: "/run/s" });
    const plan = planKeyProviderSave(onFile, {
      credential_id: "K_b_K",
      resend_credential_files: true,
    });
    expect(plan.error).toBeUndefined();
    expect(plan.update).toEqual({
      id: "keyprov-1",
      credential_id: "K_b_K",
      token_path: "/run/s",
      certificate_path: undefined,
      certificate_key_path: undefined,
    });
  });

  it("checks the credential against the auth mode", () => {
    expect(
      planKeyProviderSave(cicada(), { credential: "K_a_K:S_a_S" }).error,
    ).toMatch(/goes in its own field/);
    expect(
      planKeyProviderSave(cicada({ credential_id: undefined }), {
        credential: "S_a_S",
      }).error,
    ).toMatch(/API key/);
    expect(
      planKeyProviderSave(cicada(), { credential: "S_new_S" }).update,
    ).toEqual({
      id: "keyprov-1",
      credential: "S_new_S",
      certificate: undefined,
      certificate_key: undefined,
      encryption_key: undefined,
    });
  });

  it("never sends an auth endpoint", () => {
    const plan = planKeyProviderSave(cicada(), {
      auth_endpoint: "https://keystone.example",
      name: "renamed",
    });
    expect(plan.update).toEqual({ id: "keyprov-1", name: "renamed" });
  });

  it.each([
    ["a local path", "/srv/cicada", /url/],
    ["a file url", "file:///srv/cicada", /https/],
    ["a query", "https://cicada.other/?q=1", /query/],
  ])("refuses an endpoint with %s", (_, endpoint, message) => {
    const plan = planKeyProviderSave(cicada(), {
      endpoint,
      credential: "S_b_S",
    });
    expect(plan.error).toMatch(message);
    expect(plan.update).toBeUndefined();
  });

  it("moves to a plain http endpoint only with the credential again", () => {
    expect(
      planKeyProviderSave(cicada(), { endpoint: "http://cicada.other" }).error,
    ).toBe(ENDPOINT_REENTRY_ERROR);
    const plan = planKeyProviderSave(cicada(), {
      endpoint: "http://cicada.other",
      credential: "S_b_S",
    });
    expect(plan.error).toBeUndefined();
    expect(plan.update).toMatchObject({
      endpoint: "http://cicada.other",
      credential: "S_b_S",
    });
  });
});

describe("appKeyLoadChain", () => {
  const key = (
    id: string,
    over: Partial<Types.EncryptionKeyEntity> = {},
  ): Types.EncryptionKeyEntity =>
    ({
      id,
      name: id,
      kind: Types.EncryptionKeyKind.External,
      ...over,
    }) as Types.EncryptionKeyEntity;
  const keyProvider = (id: string, encryption_key?: string) =>
    ({ id, encryption_key }) as Types.KeyProviderRecord;

  it("walks the app key through its providers' bootstrap keys", () => {
    const chain = appKeyLoadChain(
      [
        key("app", { app: true, provider: "p1" }),
        key("boot", { provider: "p2" }),
        key("root", { kind: Types.EncryptionKeyKind.Disk }),
        key("other", { provider: "p3" }),
      ],
      [
        keyProvider("p1", "boot"),
        keyProvider("p2", "root"),
        keyProvider("p3", "root"),
      ],
    );
    expect(chain.appKey?.id).toBe("app");
    expect([...chain.keys]).toEqual(["app", "boot", "root"]);
    expect([...chain.providers]).toEqual(["p1", "p2"]);
  });

  it("is empty without an app key", () => {
    const chain = appKeyLoadChain(
      [key("k", { provider: "p1" })],
      [keyProvider("p1")],
    );
    expect(chain.appKey).toBeUndefined();
    expect(chain.providers.size).toBe(0);
  });

  it("stops at a row the lists leave out, and on a loop", () => {
    expect([
      ...appKeyLoadChain(
        [key("app", { app: true, provider: "p1" })],
        [keyProvider("p1", "archived")],
      ).providers,
    ]).toEqual(["p1"]);
    const looped = appKeyLoadChain(
      [key("app", { app: true, provider: "p1" }), key("b", { provider: "p2" })],
      [keyProvider("p1", "b"), keyProvider("p2", "app")],
    );
    expect([...looped.providers]).toEqual(["p1", "p2"]);
  });
});

describe("kmsHttpWarning", () => {
  it("warns of a KMS reached over plain http", () => {
    expect(kmsHttpWarning(" HTTP://bao.internal:8200")).toMatch(
      /the KMS credential and the key material travel unencrypted/,
    );
    expect(
      kmsHttpWarning("https://barbican.test", "http://keystone.test"),
    ).toMatch(/auth endpoint: the KMS credential travels unencrypted/);
    expect(
      kmsHttpWarning("https://barbican.test", "https://keystone.test"),
    ).toBeNull();
    expect(kmsHttpWarning(undefined)).toBeNull();
  });
});

describe("planKeyProviderSave Vault settings", () => {
  const vault = provider({
    kind: Types.KeyProviderKind.Vault,
    token_path: undefined,
    credential_set: true,
    kv_mount: "teams/a",
  });

  it("sends them as drafted, an empty one as the api's clear", () => {
    expect(
      planKeyProviderSave(vault, {
        kv_mount: "",
        auth_mount: "auth/team-approle",
      }),
    ).toEqual({
      reentry: NO_REENTRY,
      update: {
        id: "keyprov-1",
        kv_mount: "",
        auth_mount: "auth/team-approle",
      },
      moveKey: undefined,
    });
  });

  it("refuses one Core refuses, sending nothing", () => {
    const plan = planKeyProviderSave(vault, { auth_mount: "approle" });
    expect(plan.error).toBe(
      "Invalid Vault 'auth_mount': an auth method is mounted under 'auth/', eg. 'auth/approle'",
    );
    expect(plan.update).toBeUndefined();
  });
});

describe("planKeyProviderSave workload identity", () => {
  const PATH = "/var/run/secrets/tokens/cicada";
  /** A Vault provider on a workload identity, as its role. */
  const onIdentity = provider({
    kind: Types.KeyProviderKind.Vault,
    endpoint: "https://vault.example",
    token_path: undefined,
    credential_set: false,
    jwt_path: PATH,
    role: "cicada",
  });
  /** A Vault provider holding its token inline. */
  const inlineVault = provider({
    kind: Types.KeyProviderKind.Vault,
    endpoint: "https://vault.example",
    token_path: undefined,
    credential_set: true,
  });

  it("counts as holding a credential", () => {
    expect(keyProviderHoldsCredential(onIdentity)).toBe(true);
  });

  it("switches a provider to a workload identity, with its role", () => {
    const plan = planKeyProviderSave(inlineVault, {
      jwt_path: PATH,
      role: "cicada",
    });
    expect(plan).toEqual({
      reentry: NO_REENTRY,
      update: { id: "keyprov-1", jwt_path: PATH, role: "cicada" },
      moveKey: undefined,
    });
  });

  it("needs the role of a Vault identity, in Core's words", () => {
    expect(planKeyProviderSave(inlineVault, { jwt_path: PATH }).error).toBe(
      "'jwt_path' on a Vault provider needs 'role'",
    );
    // Clearing the stored role while the identity stays.
    expect(planKeyProviderSave(onIdentity, { role: "" }).error).toBe(
      "'jwt_path' on a Vault provider needs 'role'",
    );
    // A Barbican identity needs its idp and project.
    const barbican = provider({
      kind: Types.KeyProviderKind.Barbican,
      token_path: undefined,
      credential_set: true,
      auth_endpoint: "https://keystone.example",
    });
    expect(
      planKeyProviderSave(barbican, { jwt_path: PATH, federation_idp: "k8s" })
        .error,
    ).toBe(
      "'jwt_path' on a Barbican provider needs 'federation_idp' and 'project_id'",
    );
    expect(
      planKeyProviderSave(barbican, {
        jwt_path: PATH,
        federation_idp: "k8s",
        project_id: "p1",
      }).update,
    ).toEqual({
      id: "keyprov-1",
      jwt_path: PATH,
      federation_idp: "k8s",
      project_id: "p1",
    });
  });

  it("refuses a workload identity next to inline material or file paths", () => {
    expect(
      planKeyProviderSave(inlineVault, {
        jwt_path: PATH,
        role: "cicada",
        credential: "hvs.token",
      }).error,
    ).toBe(IDENTITY_CREDENTIAL_CONFLICT);
    expect(
      planKeyProviderSave(inlineVault, {
        jwt_path: PATH,
        role: "cicada",
        token_path: "/run/token",
      }).error,
    ).toBe(IDENTITY_CREDENTIAL_CONFLICT);
  });

  it("clears the identity along with a new credential", () => {
    const plan = planKeyProviderSave(onIdentity, {
      credential: "hvs.token",
      encryption_key: "boot",
    });
    expect(plan.error).toBeUndefined();
    expect(plan.update).toEqual({
      id: "keyprov-1",
      credential: "hvs.token",
      certificate: undefined,
      certificate_key: undefined,
      encryption_key: "boot",
      jwt_path: "",
    });
    expect(plan.moveKey).toBeUndefined();
    expect(
      planKeyProviderSave(onIdentity, { token_path: "/run/token" }).update,
    ).toEqual({
      id: "keyprov-1",
      token_path: "/run/token",
      certificate_path: undefined,
      certificate_key_path: undefined,
      jwt_path: "",
    });
  });

  it("refuses clearing the identity without a credential", () => {
    const plan = planKeyProviderSave(onIdentity, { jwt_path: "" });
    expect(plan.error).toBe(IDENTITY_CLEAR_NEEDS_CREDENTIAL);
    expect(plan.update).toBeUndefined();
    expect(
      planKeyProviderSave(onIdentity, { jwt_path: "", credential: "t" }).update,
    ).toMatchObject({ credential: "t", jwt_path: "" });
  });

  it("needs the token file path again for a new endpoint", () => {
    expect(
      planKeyProviderSave(onIdentity, { endpoint: "https://vault.other" })
        .error,
    ).toBe(ENDPOINT_REENTRY_ERROR);
    const resent = planKeyProviderSave(onIdentity, {
      endpoint: "https://vault.other",
      resend_credential_files: true,
    });
    expect(resent.error).toBeUndefined();
    expect(resent.update).toEqual({
      id: "keyprov-1",
      endpoint: "https://vault.other",
      jwt_path: PATH,
    });
    const renewed = planKeyProviderSave(onIdentity, {
      endpoint: "https://vault.other",
      jwt_path: "/run/other-token",
    });
    expect(renewed.error).toBeUndefined();
    expect(renewed.update).toMatchObject({ jwt_path: "/run/other-token" });
  });

  it("is a super admin's to set, any admin's to clear", () => {
    expect(
      planKeyProviderSave(inlineVault, { jwt_path: PATH, role: "r" }, false)
        .error,
    ).toBe(HOST_PATH_SUPER_ADMIN);
    expect(
      planKeyProviderSave(onIdentity, { jwt_path: "/run/other" }, false).error,
    ).toBe(HOST_PATH_SUPER_ADMIN);
    expect(
      planKeyProviderSave(onIdentity, { jwt_path: "", credential: "t" }, false)
        .error,
    ).toBeUndefined();
  });

  it("drops companions edited and then abandoned for a credential", () => {
    // The role field hides once a credential is typed, but the draft
    // keeps the edit: Core would refuse it next to `jwt_path: ""`.
    const plan = planKeyProviderSave(onIdentity, {
      role: "edited",
      credential: "hvs.token",
    });
    expect(plan.error).toBeUndefined();
    expect(plan.update).toEqual({
      id: "keyprov-1",
      credential: "hvs.token",
      certificate: undefined,
      certificate_key: undefined,
      encryption_key: undefined,
      jwt_path: "",
    });
    // Blanked along with a file path, too.
    expect(
      planKeyProviderSave(onIdentity, {
        jwt_path: "",
        role: "",
        token_path: "/run/token",
      }).update,
    ).toEqual({
      id: "keyprov-1",
      token_path: "/run/token",
      certificate_path: undefined,
      certificate_key_path: undefined,
      jwt_path: "",
    });
    // On the identity they go as drafted.
    expect(planKeyProviderSave(onIdentity, { role: "edited" }).update).toEqual({
      id: "keyprov-1",
      role: "edited",
    });
  });

  it("names the identity path a file re-entry would leave behind", () => {
    // A file re-entry on an identity provider clears the identity
    // along: nothing is left behind.
    const plan = planKeyProviderSave(onIdentity, {
      endpoint: "https://vault.other",
      token_path: "/run/token",
    });
    expect(plan.error).toBeUndefined();
    expect(plan.missingPaths).toBeUndefined();
    expect(plan.update).toMatchObject({
      token_path: "/run/token",
      jwt_path: "",
    });
  });
});

describe("planKeyProviderSave OVH KMS service accounts", () => {
  const INLINE = provider({ token_path: undefined, credential_set: true });

  it("refuses a token endpoint without a client id", () => {
    expect(
      planKeyProviderSave(INLINE, {
        auth_endpoint: "https://ca.ovh.com/auth/oauth2/token",
        credential: "secret",
      }).error,
    ).toBe(OVH_TOKEN_ENDPOINT_NEEDS_CLIENT_ID);
  });

  it("refuses a client id next to a certificate", () => {
    expect(
      planKeyProviderSave(INLINE, {
        credential_id: "client",
        certificate: "PEM",
      }).error,
    ).toBe(OVH_CLIENT_ID_WITH_CERTIFICATE);
    expect(
      planKeyProviderSave(provider({ certificate_path: "/a.pem" }), {
        credential_id: "client",
      }).error,
    ).toBe(OVH_CLIENT_ID_WITH_CERTIFICATE);
    // Unless the stored certificate path is cleared along.
    expect(
      planKeyProviderSave(provider({ certificate_path: "/a.pem" }), {
        credential_id: "client",
        certificate_path: "",
      }).error,
    ).toBeUndefined();
  });

  it("clears a stored certificate when a client id is set on an inline credential", () => {
    // Core keeps a stored part the request leaves alone, and refuses
    // a certificate next to a client id: the certificate goes as
    // cleared (harmless when none is stored).
    expect(planKeyProviderSave(INLINE, { credential_id: "client" })).toEqual({
      reentry: NO_REENTRY,
      update: { id: "keyprov-1", credential_id: "client", certificate: "" },
      moveKey: undefined,
    });
    expect(
      planKeyProviderSave(INLINE, {
        credential_id: "client",
        credential: "client-secret",
      }).update,
    ).toEqual({
      id: "keyprov-1",
      credential_id: "client",
      credential: "client-secret",
      certificate: "",
      certificate_key: undefined,
      encryption_key: undefined,
    });
    // A kept client id with a new secret clears it too; a rename
    // alone leaves the credential parts out.
    const serviceAccount = provider({
      token_path: undefined,
      credential_set: true,
      credential_id: "client",
    });
    expect(
      planKeyProviderSave(serviceAccount, { credential: "new-secret" }).update,
    ).toMatchObject({ credential: "new-secret", certificate: "" });
    expect(
      planKeyProviderSave(serviceAccount, { name: "renamed" }).update,
    ).toEqual({ id: "keyprov-1", name: "renamed" });
    // Credential files: nothing inline to clear (a stored certificate
    // path is refused instead).
    expect(
      planKeyProviderSave(provider(), { credential_id: "client" }).update,
    ).toEqual({ id: "keyprov-1", credential_id: "client" });
  });

  it("clears the stored token endpoint along with the client id", () => {
    const serviceAccount = provider({
      token_path: undefined,
      credential_set: true,
      credential_id: "client",
      auth_endpoint: "https://ca.ovh.com/auth/oauth2/token",
    });
    expect(
      planKeyProviderSave(serviceAccount, { credential_id: "" }).update,
    ).toEqual({ id: "keyprov-1", credential_id: "", auth_endpoint: "" });
    // Unless the draft sets one, which has nowhere to go.
    expect(
      planKeyProviderSave(serviceAccount, {
        credential_id: "",
        auth_endpoint: "https://us.ovhcloud.com/auth/oauth2/token",
      }).error,
    ).toBe(OVH_TOKEN_ENDPOINT_NEEDS_CLIENT_ID);
    // Nothing stored, nothing to clear.
    expect(
      planKeyProviderSave(
        provider({
          token_path: undefined,
          credential_set: true,
          credential_id: "client",
        }),
        { credential_id: "" },
      ).update,
    ).toEqual({ id: "keyprov-1", credential_id: "" });
  });

  it("sends the client id with its token endpoint, which needs the secret again", () => {
    expect(
      planKeyProviderSave(INLINE, {
        credential_id: "client",
        auth_endpoint: "https://ca.ovh.com/auth/oauth2/token",
      }).error,
    ).toBe(ENDPOINT_REENTRY_ERROR);
    const plan = planKeyProviderSave(INLINE, {
      credential_id: "client",
      auth_endpoint: "https://ca.ovh.com/auth/oauth2/token",
      credential: "client-secret",
    });
    expect(plan.error).toBeUndefined();
    expect(plan.update).toEqual({
      id: "keyprov-1",
      credential_id: "client",
      auth_endpoint: "https://ca.ovh.com/auth/oauth2/token",
      credential: "client-secret",
      certificate: "",
      certificate_key: undefined,
      encryption_key: undefined,
    });
  });
});
