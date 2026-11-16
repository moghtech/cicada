import { Types } from "cicada_client";
import { describe, expect, it } from "vitest";
import { CREDENTIAL_ID_REENTRY_ERROR } from "./cicada";
import { ENDPOINT_REENTRY_ERROR } from "./endpoint-reentry";
import { HOST_PATH_ADMIN } from "./host-paths";
import {
  OVH_CLIENT_ID_WITH_CERTIFICATE,
  OVH_TOKEN_ENDPOINT_NEEDS_CLIENT_ID,
} from "./ovh-kms";
import {
  appKeyLoadChain,
  BARBICAN_AUTH_ENDPOINT_REQUIRED,
  cacheTtlError,
  CLEAR_CREDENTIAL_CONFLICT,
  CLEAR_CREDENTIAL_GIT_ONLY,
  endpointError,
  keyLoadChain,
  KIND_SERVES,
  kindServes,
  MAX_POLL_INTERVAL_SECS,
  missingPathsMessage,
  planProviderSave,
  pollIntervalError,
  PROVIDER_CREDENTIAL_CONFLICT,
  providerHoldsCredential,
  providerHttpWarning,
  providerServes,
} from "./provider";
import {
  IDENTITY_CLEAR_NEEDS_CREDENTIAL,
  IDENTITY_CREDENTIAL_CONFLICT,
} from "./provider-save";

const { OvhKms, Barbican, Vault, Cicada, Git } = Types.ProviderKind;
const { EncryptionKeys, Secrets, Filesystems } = Types.ProviderResource;

const SIGNING_KEY =
  "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC";

/** Nothing refused, nothing to re-enter. */
const NO_REENTRY = { required: false, satisfied: true };

const provider = (
  over: Partial<Types.ProviderRecord> = {},
): Types.ProviderRecord =>
  ({
    id: "prov-1",
    name: "ovh",
    kind: OvhKms,
    endpoint: "https://kms.example",
    token_path: "/run/token",
    credential_set: false,
    ...over,
  }) as unknown as Types.ProviderRecord;

describe("what a provider serves", () => {
  it("follows the kind", () => {
    expect(kindServes(OvhKms, EncryptionKeys)).toBe(true);
    expect(kindServes(OvhKms, Secrets)).toBe(false);
    expect(kindServes(Git, Filesystems)).toBe(true);
    expect(kindServes(Git, EncryptionKeys)).toBe(false);
    expect(KIND_SERVES[Cicada]).toEqual([EncryptionKeys, Secrets, Filesystems]);
  });

  it("reads the record's derived list, else the kind's", () => {
    expect(providerServes({ kind: Vault, serves: [Secrets] })).toEqual([
      Secrets,
    ]);
    expect(providerServes({ kind: Vault, serves: [] })).toEqual(
      KIND_SERVES[Vault],
    );
    expect(
      providerServes({ kind: Git } as unknown as Types.ProviderRecord),
    ).toEqual([Filesystems]);
  });
});

describe("intervals", () => {
  it.each(["", 0, "0", 300, "300", MAX_POLL_INTERVAL_SECS])(
    "accepts the poll interval %j",
    (value) => {
      expect(pollIntervalError(value)).toBeNull();
    },
  );

  it("matches the server's 100 year bound", () => {
    expect(MAX_POLL_INTERVAL_SECS).toBe(100 * 365 * 24 * 60 * 60);
    expect(pollIntervalError(MAX_POLL_INTERVAL_SECS + 1)).toMatch(
      /at most 3153600000 seconds/,
    );
  });

  it.each([-1, "-5", 1.5, "abc"])("refuses the poll interval %j", (value) => {
    expect(pollIntervalError(value)).toMatch(/whole number/);
  });

  it("takes a whole number of seconds as the cache TTL", () => {
    expect(cacheTtlError("")).toBeNull();
    expect(cacheTtlError(0)).toBeNull();
    expect(cacheTtlError("120")).toBeNull();
    expect(cacheTtlError(-1)).toMatch(/whole number/);
    expect(cacheTtlError("1.5")).toMatch(/whole number/);
  });
});

describe("endpointError", () => {
  const USERINFO = "https://user:secret@host.example.com";

  it("requires an endpoint on every kind", () => {
    expect(endpointError(Vault, " ", true)).toMatch(
      /Vault address is required/,
    );
    expect(endpointError(Barbican, "", true)).toMatch(/required/);
    expect(endpointError(OvhKms, "", true)).toMatch(/required/);
    expect(endpointError(Git, "", true)).toMatch(/cannot be empty/);
    expect(endpointError(Cicada, "", true)).toMatch(/address/);
  });

  it.each(Object.values(Types.ProviderKind))(
    "refuses url userinfo on %s",
    (kind) => {
      expect(endpointError(kind, USERINFO, true)).toMatch(/user or password/);
    },
  );

  it("leaves a local path endpoint to an admin, on Git only", () => {
    expect(endpointError(Git, "/srv/git", false)).toMatch(/^Only an admin/);
    expect(endpointError(Git, "file:///srv/git", true)).toBeNull();
    expect(endpointError(Git, "https://github.com", false)).toBeNull();
    // A Cicada endpoint is the remote Core's url, for anyone.
    expect(endpointError(Cicada, "/srv/cicada", true)).toMatch(/url/);
    expect(endpointError(Cicada, "file:///srv/cicada", true)).toMatch(/https/);
    expect(endpointError(Cicada, "http://cicada.internal", false)).toBeNull();
  });

  // Core's `ensure_kind_endpoint`: the ssh rule comes before the
  // userinfo rule, which would steer `ssh://git@host` at the
  // credential fields.
  it.each(["ssh://git@github.com/org/repo", " SSH://github.com/org/repo"])(
    "refuses the ssh endpoint %j on Git, for an admin too",
    (endpoint) => {
      for (const admin of [false, true]) {
        expect(endpointError(Git, endpoint, admin)).toMatch(
          /^'ssh:\/\/' endpoints are not supported on Git providers/,
        );
      }
    },
  );

  it.each(["http://git.internal", "HTTP://git.internal/org/repo"])(
    "refuses the cleartext endpoint %j on Git, for an admin too",
    (endpoint) => {
      for (const admin of [false, true]) {
        expect(endpointError(Git, endpoint, admin)).toMatch(
          /^Cleartext 'http:\/\/' endpoints are not supported on Git providers/,
        );
      }
    },
  );
});

describe("providerHttpWarning", () => {
  it("warns of a KMS reached over plain http, naming what the kind serves", () => {
    expect(providerHttpWarning(OvhKms, " HTTP://kms.internal")).toMatch(
      /the credential and the key material travel unencrypted/,
    );
    expect(providerHttpWarning(Vault, "http://bao.internal:8200")).toMatch(
      /the credential and the key material and the secret values travel unencrypted/,
    );
    expect(
      providerHttpWarning(
        Barbican,
        "https://barbican.test",
        "http://keystone.test",
      ),
    ).toMatch(/auth endpoint: the credential travels unencrypted/);
    expect(
      providerHttpWarning(
        Barbican,
        "https://barbican.test",
        "https://keystone.test",
      ),
    ).toBeNull();
    expect(providerHttpWarning(Vault, undefined)).toBeNull();
  });

  it("words a Cicada provider's per auth mode, and never a git host's", () => {
    expect(
      providerHttpWarning(Cicada, "http://c.test", null, "ApiKey"),
    ).toMatch(
      /API secret, the API tokens and the key material, secret values and file contents/,
    );
    expect(
      providerHttpWarning(Cicada, "http://c.test", null, "SigningKey"),
    ).not.toMatch(/API secret/);
    // The server refuses a git host over http: nothing to warn of.
    expect(providerHttpWarning(Git, "http://git.test")).toBeNull();
  });
});

describe("planProviderSave", () => {
  it("refuses a credential in the endpoint url", () => {
    const plan = planProviderSave(provider(), {
      endpoint: "https://user:secret@kms.other",
      credential: "token",
    });
    expect(plan.error).toMatch(/user or password/);
    expect(plan.update).toBeUndefined();
  });

  it("sends an emptied stored path as the api's clear", () => {
    const plan = planProviderSave(provider(), {
      token_path: "",
      certificate_path: "/run/cert.pem",
      certificate_key_path: "/run/cert.key",
    });
    expect(plan).toEqual({
      reentry: NO_REENTRY,
      update: {
        id: "prov-1",
        token_path: "",
        certificate_path: "/run/cert.pem",
        certificate_key_path: "/run/cert.key",
      },
      moveKey: undefined,
    });
  });

  it("leaves out a blank path the provider never had", () => {
    const plan = planProviderSave(provider({ token_path: undefined }), {
      certificate_path: "",
    });
    expect(plan).toEqual({
      reentry: NO_REENTRY,
      update: undefined,
      moveKey: undefined,
    });
  });

  it("clears a path on its own, without new files", () => {
    const plan = planProviderSave(
      provider({ certificate_path: "/run/cert.pem" }),
      { certificate_path: "" },
    );
    expect(plan.error).toBeUndefined();
    expect(plan.update).toEqual({ id: "prov-1", certificate_path: "" });
  });

  it("refuses inline material together with new file paths", () => {
    const plan = planProviderSave(provider(), {
      credential: "secret",
      token_path: "/run/other",
    });
    expect(plan.error).toBe(PROVIDER_CREDENTIAL_CONFLICT);
    expect(plan.update).toBeUndefined();
  });

  it("sends inline material without touching the paths", () => {
    const plan = planProviderSave(provider(), {
      credential: "secret",
      token_path: "",
      encryption_key: "enckey-1",
    });
    expect(plan.error).toBeUndefined();
    expect(plan.update).toEqual({
      id: "prov-1",
      credential: "secret",
      certificate: undefined,
      certificate_key: undefined,
      encryption_key: "enckey-1",
    });
  });

  it("moves the stored credential when only the bootstrap key changes", () => {
    const plan = planProviderSave(
      provider({ token_path: undefined, credential_set: true }),
      { encryption_key: "enckey-2" },
    );
    expect(plan).toEqual({
      reentry: NO_REENTRY,
      update: undefined,
      moveKey: { id: "prov-1", encryption_key: "enckey-2" },
    });
  });

  it("sends other field changes on their own", () => {
    const plan = planProviderSave(provider(), { name: "renamed" });
    expect(plan.error).toBeUndefined();
    expect(plan.update).toEqual({ id: "prov-1", name: "renamed" });
    expect(
      planProviderSave(provider({ kind: Vault }), { cache_ttl_secs: 30 }),
    ).toEqual({
      reentry: NO_REENTRY,
      update: { id: "prov-1", cache_ttl_secs: 30 },
      moveKey: undefined,
    });
  });

  it("checks the intervals, in the inputs' words", () => {
    expect(
      planProviderSave(provider({ kind: Git }), { poll_interval_secs: -1 })
        .error,
    ).toMatch(/whole number/);
    expect(
      planProviderSave(provider({ kind: Vault }), { cache_ttl_secs: 1.5 })
        .error,
    ).toMatch(/whole number/);
  });
});

describe("planProviderSave endpoint changes", () => {
  const INLINE = provider({ token_path: undefined, credential_set: true });

  it("refuses a new endpoint without the credential", () => {
    const plan = planProviderSave(INLINE, { endpoint: "https://kms.other" });
    expect(plan.error).toBe(ENDPOINT_REENTRY_ERROR);
    expect(plan.reentry).toEqual({ required: true, satisfied: false });
    expect(plan.update).toBeUndefined();
  });

  it("refuses a new endpoint on a provider reading credential files", () => {
    const plan = planProviderSave(provider(), {
      endpoint: "https://kms.other",
    });
    expect(plan.error).toBe(ENDPOINT_REENTRY_ERROR);
  });

  it("compares the endpoint as the server does", () => {
    // Whitespace or a trailing slash around the stored value, or an
    // emptied input, is no change.
    for (const endpoint of [
      "  https://kms.example ",
      "https://kms.example/",
      "",
      "   ",
    ]) {
      const plan = planProviderSave(INLINE, { endpoint });
      expect(plan.error).toBeUndefined();
      expect(plan.reentry.required).toBe(false);
    }
  });

  it("lets a provider without a credential move freely", () => {
    const plan = planProviderSave(
      provider({ token_path: undefined, credential_set: false }),
      { endpoint: "https://kms.other" },
    );
    expect(plan.error).toBeUndefined();
    expect(plan.update).toEqual({
      id: "prov-1",
      endpoint: "https://kms.other",
    });
  });

  it("sends only the OVH KMS parts entered with a new endpoint", () => {
    const plan = planProviderSave(INLINE, {
      endpoint: "https://kms.other",
      credential: "new-token",
    });
    expect(plan.error).toBeUndefined();
    expect(plan.reentry).toEqual({ required: true, satisfied: true });
    // The stored certificate is cleared, not merged and sent on.
    expect(plan.update).toEqual({
      id: "prov-1",
      endpoint: "https://kms.other",
      credential: "new-token",
      certificate: "",
      certificate_key: undefined,
      encryption_key: undefined,
    });
  });

  it("takes a certificate alone as the OVH KMS credential", () => {
    const plan = planProviderSave(INLINE, {
      endpoint: "https://kms.other",
      certificate: "PEM",
    });
    expect(plan.error).toBeUndefined();
    expect(plan.update).toMatchObject({ credential: "", certificate: "PEM" });
  });

  it("does not take a certificate key alone", () => {
    const plan = planProviderSave(INLINE, {
      endpoint: "https://kms.other",
      certificate_key: "KEY",
    });
    expect(plan.error).toBe(ENDPOINT_REENTRY_ERROR);
  });

  it("resends the stored credential file paths", () => {
    const plan = planProviderSave(
      provider({
        certificate_path: "/run/cert.pem",
        certificate_key_path: "/run/cert.key",
      }),
      { endpoint: "https://kms.other", resend_credential_files: true },
    );
    expect(plan.error).toBeUndefined();
    expect(plan.update).toEqual({
      id: "prov-1",
      endpoint: "https://kms.other",
      token_path: "/run/token",
      certificate_path: "/run/cert.pem",
      certificate_key_path: "/run/cert.key",
    });
  });

  it("takes new credential file paths", () => {
    const plan = planProviderSave(INLINE, {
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
      const plan = planProviderSave(CERT_FILES, {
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
      const plan = planProviderSave(both, {
        endpoint: "https://kms.other",
        token_path: "/run/new-token",
      });
      expect(plan.missingPaths).toEqual(["certificate_path"]);
      expect(plan.error).toMatch(/the Certificate File Path \(\/a\.pem\)/);
      expect(plan.update).toBeUndefined();
    });

    it("names every path left behind", () => {
      const all = provider({
        certificate_path: "/a.pem",
        certificate_key_path: "/a.key",
      });
      const plan = planProviderSave(all, {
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
      const plan = planProviderSave(CERT_FILES, {
        endpoint: "https://kms.other",
        certificate_path: "/b.pem",
        certificate_key_path: "",
      });
      expect(plan.error).toBeUndefined();
      expect(plan.missingPaths).toBeUndefined();
      expect(plan.update).toEqual({
        id: "prov-1",
        endpoint: "https://kms.other",
        token_path: undefined,
        certificate_path: "/b.pem",
        certificate_key_path: "",
      });
    });

    it("takes the stored key path set again", () => {
      const plan = planProviderSave(CERT_FILES, {
        endpoint: "https://kms.other",
        certificate_path: "/b.pem",
        certificate_key_path: "/b.key",
      });
      expect(plan.error).toBeUndefined();
      expect(plan.missingPaths).toBeUndefined();
      expect(plan.update).toMatchObject({
        endpoint: "https://kms.other",
        certificate_path: "/b.pem",
        certificate_key_path: "/b.key",
      });
    });

    it("does not take a blank path as a new one", () => {
      // The server trims a blank path to the clear: not a re-entry.
      const plan = planProviderSave(provider(), {
        endpoint: "https://kms.other",
        token_path: "   ",
      });
      expect(plan.error).toBe(ENDPOINT_REENTRY_ERROR);
    });

    it("leaves nothing behind without an endpoint change", () => {
      const plan = planProviderSave(CERT_FILES, { certificate_path: "/b.pem" });
      expect(plan.error).toBeUndefined();
      expect(plan.missingPaths).toBeUndefined();
      expect(plan.update).toMatchObject({ certificate_path: "/b.pem" });
    });
  });

  it("ignores a leftover resend without an endpoint change", () => {
    const plan = planProviderSave(provider(), {
      name: "renamed",
      resend_credential_files: true,
    });
    expect(plan.update).toEqual({ id: "prov-1", name: "renamed" });
  });

  it("refuses resending files next to inline material", () => {
    const plan = planProviderSave(provider(), {
      endpoint: "https://kms.other",
      resend_credential_files: true,
      credential: "secret",
    });
    expect(plan.error).toBe(PROVIDER_CREDENTIAL_CONFLICT);
  });

  it("guards a Barbican provider's Keystone auth endpoint too", () => {
    const barbican = provider({
      kind: Barbican,
      token_path: undefined,
      credential_set: true,
      auth_endpoint: "https://keystone.example",
    });
    expect(
      planProviderSave(barbican, { auth_endpoint: "https://keystone.other" })
        .error,
    ).toBe(ENDPOINT_REENTRY_ERROR);
    // Unchanged once trimmed.
    expect(
      planProviderSave(barbican, {
        auth_endpoint: " https://keystone.example ",
      }).error,
    ).toBeUndefined();
    // A credential in the url is refused before the re-entry rule.
    expect(
      planProviderSave(barbican, {
        auth_endpoint: "https://user:secret@keystone.other",
      }).error,
    ).toMatch(/user or password/);
    // Core refuses a Barbican provider without a Keystone endpoint:
    // blanking it is refused before the re-entry rule too.
    for (const auth_endpoint of ["", "  "]) {
      const blanked = planProviderSave(barbican, {
        auth_endpoint,
        credential: "app-secret",
      });
      expect(blanked.error).toBe(BARBICAN_AUTH_ENDPOINT_REQUIRED);
      expect(blanked.update).toBeUndefined();
    }
    // An OVH KMS service account's token endpoint may be blanked (back
    // to the EU default).
    const serviceAccount = provider({
      token_path: undefined,
      credential_set: true,
      credential_id: "client",
      auth_endpoint: "https://ca.ovh.com/auth/oauth2/token",
    });
    expect(
      planProviderSave(serviceAccount, { auth_endpoint: "" }).error,
    ).toBeUndefined();
    const plan = planProviderSave(barbican, {
      auth_endpoint: "https://keystone.other",
      credential: "app-secret",
    });
    expect(plan.error).toBeUndefined();
    // Not OVH KMS: no certificate parts.
    expect(plan.update).toEqual({
      id: "prov-1",
      auth_endpoint: "https://keystone.other",
      credential: "app-secret",
      encryption_key: undefined,
    });
  });

  it("resends a Vault provider's stored token path", () => {
    const onFile = provider({
      kind: Vault,
      endpoint: "https://vault.example",
      credential_set: false,
      token_path: "/run/t",
    });
    expect(
      planProviderSave(onFile, { endpoint: "https://vault.other" }).error,
    ).toBe(ENDPOINT_REENTRY_ERROR);
    const plan = planProviderSave(onFile, {
      endpoint: "https://vault.other",
      resend_credential_files: true,
    });
    expect(plan.error).toBeUndefined();
    expect(plan.update).toEqual({
      id: "prov-1",
      endpoint: "https://vault.other",
      token_path: "/run/t",
    });
  });
});

describe("planProviderSave for Git providers", () => {
  const git = (over: Partial<Types.ProviderRecord> = {}) =>
    provider({
      kind: Git,
      name: "github",
      endpoint: "https://github.com",
      token_path: undefined,
      credential_set: true,
      ...over,
    });

  it("refuses a credential in the endpoint url", () => {
    const plan = planProviderSave(
      git(),
      { endpoint: "https://oauth2:glpat-x@git.other", credential: "glpat-x" },
      true,
    );
    expect(plan.error).toMatch(/user or password/);
    expect(plan.update).toBeUndefined();
  });

  it("refuses a new endpoint without the token", () => {
    const plan = planProviderSave(
      git(),
      { endpoint: "https://git.other" },
      false,
    );
    expect(plan.error).toBe(ENDPOINT_REENTRY_ERROR);
    expect(plan.update).toBeUndefined();
  });

  it("sees a trailing slash as the same endpoint", () => {
    const plan = planProviderSave(
      git(),
      { endpoint: "https://github.com/" },
      false,
    );
    expect(plan.error).toBeUndefined();
    expect(plan.reentry.required).toBe(false);
  });

  it("sends a new endpoint with the token again", () => {
    const plan = planProviderSave(
      git(),
      { endpoint: "https://git.other", credential: "pat" },
      false,
    );
    expect(plan.error).toBeUndefined();
    expect(plan.update).toEqual({
      id: "prov-1",
      endpoint: "https://git.other",
      credential: "pat",
      encryption_key: undefined,
    });
  });

  it("clears the credential in the same request as a new endpoint", () => {
    // One request, applied or refused as a whole: a clear sent on
    // its own first would drop the token even when the endpoint
    // change is then refused.
    const plan = planProviderSave(
      git(),
      { endpoint: "https://git.other", clear_credential: true },
      false,
    );
    expect(plan).toEqual({
      reentry: { required: true, satisfied: true },
      update: {
        id: "prov-1",
        endpoint: "https://git.other",
        clear_credential: true,
      },
      moveKey: undefined,
    });
    // A token file path's credential too.
    expect(
      planProviderSave(
        git({ credential_set: false, token_path: "/run/pat" }),
        { endpoint: "https://git.other", clear_credential: true },
        false,
      ).update,
    ).toEqual({
      id: "prov-1",
      endpoint: "https://git.other",
      clear_credential: true,
    });
  });

  it("clears without an endpoint change", () => {
    expect(
      planProviderSave(git(), { clear_credential: true }, false).update,
    ).toEqual({ id: "prov-1", clear_credential: true });
  });

  it("lets a provider for public repositories move freely", () => {
    const plan = planProviderSave(
      git({ credential_set: false }),
      { endpoint: "https://git.other" },
      false,
    );
    expect(plan.error).toBeUndefined();
    expect(plan.update).toEqual({
      id: "prov-1",
      endpoint: "https://git.other",
    });
  });

  it("sends a token on a provider storing none without a key: the default applies", () => {
    // Public repositories: no stored credential, so no current key;
    // the server seals the new token under the default key.
    const anonymous = git({ credential_set: false });
    expect(planProviderSave(anonymous, { credential: "pat" }, false)).toEqual({
      reentry: NO_REENTRY,
      update: { id: "prov-1", credential: "pat", encryption_key: undefined },
      moveKey: undefined,
    });
    // A picked key goes along.
    expect(
      planProviderSave(
        anonymous,
        { credential: "pat", encryption_key: "enckey-1" },
        false,
      ).update,
    ).toEqual({ id: "prov-1", credential: "pat", encryption_key: "enckey-1" });
    // A token file provider stores none either.
    expect(
      planProviderSave(
        git({ credential_set: false, token_path: "/run/pat" }),
        { credential: "pat" },
        true,
      ).update,
    ).toEqual({ id: "prov-1", credential: "pat", encryption_key: undefined });
    // A key alone moves nothing on a provider storing no credential:
    // nothing is sent.
    expect(
      planProviderSave(anonymous, { encryption_key: "enckey-1" }, false),
    ).toEqual({ reentry: NO_REENTRY, update: undefined, moveKey: undefined });
  });

  it("refuses more than one credential change", () => {
    expect(
      planProviderSave(
        git(),
        { credential: "pat", clear_credential: true },
        false,
      ).error,
    ).toBe(CLEAR_CREDENTIAL_CONFLICT);
    expect(
      planProviderSave(
        git(),
        { token_path: "/run/pat", clear_credential: true },
        true,
      ).error,
    ).toBe(CLEAR_CREDENTIAL_CONFLICT);
  });

  it("refuses a local endpoint from anyone but an admin", () => {
    expect(
      planProviderSave(
        git({ credential_set: false }),
        { endpoint: "/srv/git" },
        false,
      ).error,
    ).toMatch(/^Only an admin/);
    expect(
      planProviderSave(
        git({ credential_set: false }),
        { endpoint: "file:///srv/git" },
        true,
      ).error,
    ).toBeUndefined();
  });

  it("moves the stored token when only the key changes", () => {
    const plan = planProviderSave(git(), { encryption_key: "enckey-2" }, false);
    expect(plan.update).toBeUndefined();
    expect(plan.moveKey).toEqual({ id: "prov-1", encryption_key: "enckey-2" });
  });

  it("sends the poll interval on its own", () => {
    expect(planProviderSave(git(), { poll_interval_secs: 0 }).update).toEqual({
      id: "prov-1",
      poll_interval_secs: 0,
    });
  });
});

describe("planProviderSave for Cicada providers", () => {
  /** A Cicada provider in api key mode, holding its secret inline. */
  const cicada = (over: Partial<Types.ProviderRecord> = {}) =>
    provider({
      kind: Cicada,
      endpoint: "https://cicada.example",
      credential_id: "K_a_K",
      token_path: undefined,
      credential_set: true,
      ...over,
    });

  it("refuses an auth mode switch without the credential", () => {
    const plan = planProviderSave(cicada(), { auth_mode: "SigningKey" });
    expect(plan.error).toBe(CREDENTIAL_ID_REENTRY_ERROR);
    expect(plan.reentry).toEqual({
      required: true,
      satisfied: false,
      credentialIdChanged: true,
    });
    expect(plan.update).toBeUndefined();
  });

  it("switches to signing key auth with the private key", () => {
    const plan = planProviderSave(cicada(), {
      auth_mode: "SigningKey",
      // Left over from api key mode: hidden, never sent.
      credential_id: "K_b_K",
      credential: SIGNING_KEY,
    });
    expect(plan.error).toBeUndefined();
    expect(plan.update).toEqual({
      id: "prov-1",
      credential_id: "",
      credential: SIGNING_KEY,
      encryption_key: undefined,
    });
  });

  it("switches to api key auth with the key and its secret", () => {
    const signing = cicada({ credential_id: undefined });
    // The credential is asked for as soon as api key auth is chosen.
    const chosen = planProviderSave(signing, { auth_mode: "ApiKey" });
    expect(chosen.error).toMatch(/Enter the remote API key/);
    expect(chosen.reentry).toEqual({
      required: true,
      satisfied: false,
      credentialIdChanged: true,
    });
    const plan = planProviderSave(signing, {
      auth_mode: "ApiKey",
      credential_id: " K_b_K ",
      credential: "S_b_S",
    });
    expect(plan.error).toBeUndefined();
    expect(plan.update).toEqual({
      id: "prov-1",
      credential_id: "K_b_K",
      credential: "S_b_S",
      encryption_key: undefined,
    });
  });

  it("needs the secret again for another api key", () => {
    expect(planProviderSave(cicada(), { credential_id: "K_b_K" }).error).toBe(
      CREDENTIAL_ID_REENTRY_ERROR,
    );
    // The stored key sent back is no change.
    expect(planProviderSave(cicada(), { credential_id: " K_a_K " })).toEqual({
      reentry: { required: false, satisfied: true },
      update: undefined,
      moveKey: undefined,
    });
  });

  it("resends the stored credential file for another api key", () => {
    const onFile = cicada({ credential_set: false, token_path: "/run/s" });
    const plan = planProviderSave(onFile, {
      credential_id: "K_b_K",
      resend_credential_files: true,
    });
    expect(plan.error).toBeUndefined();
    expect(plan.update).toEqual({
      id: "prov-1",
      credential_id: "K_b_K",
      token_path: "/run/s",
    });
  });

  it("checks the credential against the auth mode", () => {
    expect(
      planProviderSave(cicada(), { credential: "K_a_K:S_a_S" }).error,
    ).toMatch(/goes in its own field/);
    expect(
      planProviderSave(cicada({ credential_id: undefined }), {
        credential: "S_a_S",
      }).error,
    ).toMatch(/API key/);
    expect(
      planProviderSave(cicada(), { credential: "S_new_S" }).update,
    ).toEqual({
      id: "prov-1",
      credential: "S_new_S",
      encryption_key: undefined,
    });
  });

  it("refuses a bad api key", () => {
    expect(
      planProviderSave(cicada(), {
        credential_id: "role-id",
        credential: "S_b_S",
      }).error,
    ).toMatch(/K_…_K/);
  });

  it("never sends an auth endpoint", () => {
    const plan = planProviderSave(cicada(), {
      auth_endpoint: "https://keystone.example",
      cache_ttl_secs: 30,
    });
    expect(plan.update).toEqual({ id: "prov-1", cache_ttl_secs: 30 });
  });

  it("never clears the credential", () => {
    expect(planProviderSave(cicada(), { clear_credential: true }).error).toBe(
      CLEAR_CREDENTIAL_GIT_ONLY,
    );
    expect(
      planProviderSave(provider({ kind: Vault }), { clear_credential: true })
        .error,
    ).toBe(CLEAR_CREDENTIAL_GIT_ONLY);
  });

  it.each([
    ["a local path", "/srv/cicada", /url/],
    ["a file url", "file:///srv/cicada", /https/],
    ["a query", "https://cicada.other/?q=1", /query/],
  ])(
    "refuses an endpoint with %s, even for an admin",
    (_, endpoint, message) => {
      const plan = planProviderSave(
        cicada(),
        { endpoint, credential: "S_b_S" },
        true,
      );
      expect(plan.error).toMatch(message);
      expect(plan.update).toBeUndefined();
    },
  );

  it("moves to a plain http endpoint only with the credential again", () => {
    expect(
      planProviderSave(cicada(), { endpoint: "http://cicada.other" }).error,
    ).toBe(ENDPOINT_REENTRY_ERROR);
    const plan = planProviderSave(cicada(), {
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

describe("planProviderSave Vault settings", () => {
  const vault = provider({
    kind: Vault,
    endpoint: "https://vault.example",
    token_path: undefined,
    credential_set: true,
    kv_mount: "teams/a",
  });

  it("sends them as drafted, an empty one as the api's clear", () => {
    expect(
      planProviderSave(vault, {
        kv_mount: "",
        auth_mount: "auth/team-approle",
      }),
    ).toEqual({
      reentry: NO_REENTRY,
      update: { id: "prov-1", kv_mount: "", auth_mount: "auth/team-approle" },
      moveKey: undefined,
    });
  });

  it("refuses one Core refuses, sending nothing", () => {
    const plan = planProviderSave(vault, { auth_mount: "approle" });
    expect(plan.error).toBe(
      "Invalid Vault 'auth_mount': an auth method is mounted under 'auth/', eg. 'auth/approle'",
    );
    expect(plan.update).toBeUndefined();
    expect(planProviderSave(vault, { kv_mount: "teams/a/" }).error).toBe(
      "Invalid Vault 'kv_mount': write it without surrounding slashes or whitespace",
    );
  });
});

describe("planProviderSave workload identity", () => {
  const PATH = "/var/run/secrets/tokens/cicada";
  /** A Vault provider on a workload identity, as its role. */
  const onIdentity = provider({
    kind: Vault,
    endpoint: "https://vault.example",
    token_path: undefined,
    credential_set: false,
    jwt_path: PATH,
    role: "cicada",
  });
  /** A Vault provider holding its token inline. */
  const inlineVault = provider({
    kind: Vault,
    endpoint: "https://vault.example",
    token_path: undefined,
    credential_set: true,
  });

  it("counts as holding a credential", () => {
    expect(providerHoldsCredential(onIdentity)).toBe(true);
    expect(providerHoldsCredential(inlineVault)).toBe(true);
    expect(
      providerHoldsCredential(
        provider({ kind: Git, token_path: undefined, credential_set: false }),
      ),
    ).toBe(false);
  });

  it("switches a provider to a workload identity, with its role", () => {
    const plan = planProviderSave(inlineVault, {
      jwt_path: PATH,
      role: "cicada",
    });
    expect(plan).toEqual({
      reentry: NO_REENTRY,
      update: { id: "prov-1", jwt_path: PATH, role: "cicada" },
      moveKey: undefined,
    });
  });

  it("needs the role of a Vault identity, in Core's words", () => {
    expect(planProviderSave(inlineVault, { jwt_path: PATH }).error).toBe(
      "'jwt_path' on a Vault provider needs 'role'",
    );
    // Clearing the stored role while the identity stays.
    expect(planProviderSave(onIdentity, { role: "" }).error).toBe(
      "'jwt_path' on a Vault provider needs 'role'",
    );
    // A Barbican identity needs its idp and project.
    const barbican = provider({
      kind: Barbican,
      token_path: undefined,
      credential_set: true,
      auth_endpoint: "https://keystone.example",
    });
    expect(
      planProviderSave(barbican, { jwt_path: PATH, federation_idp: "k8s" })
        .error,
    ).toBe(
      "'jwt_path' on a Barbican provider needs 'federation_idp' and 'project_id'",
    );
    expect(
      planProviderSave(barbican, {
        jwt_path: PATH,
        federation_idp: "k8s",
        federation_protocol: "",
        project_id: "p1",
      }).update,
    ).toEqual({
      id: "prov-1",
      jwt_path: PATH,
      federation_idp: "k8s",
      federation_protocol: "",
      project_id: "p1",
    });
  });

  it("refuses a workload identity next to inline material or file paths", () => {
    expect(
      planProviderSave(inlineVault, {
        jwt_path: PATH,
        role: "cicada",
        credential: "hvs.token",
      }).error,
    ).toBe(IDENTITY_CREDENTIAL_CONFLICT);
    expect(
      planProviderSave(inlineVault, {
        jwt_path: PATH,
        role: "cicada",
        token_path: "/run/token",
      }).error,
    ).toBe(IDENTITY_CREDENTIAL_CONFLICT);
  });

  it("clears the identity along with a new credential", () => {
    const plan = planProviderSave(onIdentity, {
      credential: "hvs.token",
      encryption_key: "boot",
    });
    expect(plan.error).toBeUndefined();
    expect(plan.update).toEqual({
      id: "prov-1",
      credential: "hvs.token",
      encryption_key: "boot",
      jwt_path: "",
    });
    expect(plan.moveKey).toBeUndefined();
    expect(
      planProviderSave(onIdentity, { token_path: "/run/token" }).update,
    ).toEqual({
      id: "prov-1",
      token_path: "/run/token",
      certificate_path: undefined,
      certificate_key_path: undefined,
      jwt_path: "",
    });
  });

  it("clears a Cicada identity along with a credential, in the credential's auth mode", () => {
    const cicadaIdentity = provider({
      kind: Cicada,
      endpoint: "https://cicada.example",
      token_path: undefined,
      credential_set: false,
      jwt_path: PATH,
    });
    expect(
      planProviderSave(cicadaIdentity, {
        auth_mode: "ApiKey",
        credential_id: "K_a_K",
        credential: "S_a_S",
        encryption_key: "boot",
      }).update,
    ).toEqual({
      id: "prov-1",
      credential_id: "K_a_K",
      credential: "S_a_S",
      encryption_key: "boot",
      jwt_path: "",
    });
    // Signing key auth by default: nothing is stored to tell.
    expect(
      planProviderSave(cicadaIdentity, { credential: "S_a_S" }).error,
    ).toMatch(/looks like an API key/);
    expect(
      planProviderSave(cicadaIdentity, {
        credential: SIGNING_KEY,
        encryption_key: "boot",
      }).update,
    ).toEqual({
      id: "prov-1",
      credential: SIGNING_KEY,
      encryption_key: "boot",
      jwt_path: "",
    });
    // Without a key picked the server seals the new credential under
    // the default key (the identity stored no inline credential).
    expect(
      planProviderSave(cicadaIdentity, { credential: SIGNING_KEY }).update,
    ).toEqual({
      id: "prov-1",
      credential: SIGNING_KEY,
      encryption_key: undefined,
      jwt_path: "",
    });
  });

  it("refuses clearing the identity without a credential", () => {
    const plan = planProviderSave(onIdentity, { jwt_path: "" });
    expect(plan.error).toBe(IDENTITY_CLEAR_NEEDS_CREDENTIAL);
    expect(plan.update).toBeUndefined();
    expect(
      planProviderSave(onIdentity, {
        jwt_path: "",
        credential: "t",
        encryption_key: "boot",
      }).update,
    ).toMatchObject({ credential: "t", encryption_key: "boot", jwt_path: "" });
  });

  it("needs the token file path again for a new endpoint", () => {
    expect(
      planProviderSave(onIdentity, { endpoint: "https://vault.other" }).error,
    ).toBe(ENDPOINT_REENTRY_ERROR);
    const resent = planProviderSave(onIdentity, {
      endpoint: "https://vault.other",
      resend_credential_files: true,
    });
    expect(resent.error).toBeUndefined();
    expect(resent.update).toEqual({
      id: "prov-1",
      endpoint: "https://vault.other",
      jwt_path: PATH,
    });
    const renewed = planProviderSave(onIdentity, {
      endpoint: "https://vault.other",
      jwt_path: "/run/other-token",
    });
    expect(renewed.error).toBeUndefined();
    expect(renewed.update).toMatchObject({ jwt_path: "/run/other-token" });
  });

  it("is an admin's to set, anyone's to clear", () => {
    expect(
      planProviderSave(inlineVault, { jwt_path: PATH, role: "r" }, false).error,
    ).toBe(HOST_PATH_ADMIN);
    expect(
      planProviderSave(onIdentity, { jwt_path: "/run/other" }, false).error,
    ).toBe(HOST_PATH_ADMIN);
    expect(
      planProviderSave(
        onIdentity,
        { jwt_path: "", credential: "t", encryption_key: "boot" },
        false,
      ).error,
    ).toBeUndefined();
  });

  it("drops companions edited and then abandoned for a credential", () => {
    // The role field hides once a credential is typed, but the draft
    // keeps the edit: Core would refuse it next to `jwt_path: ""`.
    const plan = planProviderSave(onIdentity, {
      role: "edited",
      credential: "hvs.token",
      encryption_key: "boot",
    });
    expect(plan.error).toBeUndefined();
    expect(plan.update).toEqual({
      id: "prov-1",
      credential: "hvs.token",
      encryption_key: "boot",
      jwt_path: "",
    });
    // On the identity they go as drafted.
    expect(planProviderSave(onIdentity, { role: "edited" }).update).toEqual({
      id: "prov-1",
      role: "edited",
    });
  });

  it("names no identity path a file re-entry would leave behind", () => {
    // A file re-entry on an identity provider clears the identity
    // along: nothing is left behind.
    const plan = planProviderSave(onIdentity, {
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

describe("planProviderSave OVH KMS service accounts", () => {
  const INLINE = provider({ token_path: undefined, credential_set: true });

  it("refuses a token endpoint without a client id", () => {
    expect(
      planProviderSave(INLINE, {
        auth_endpoint: "https://ca.ovh.com/auth/oauth2/token",
        credential: "secret",
      }).error,
    ).toBe(OVH_TOKEN_ENDPOINT_NEEDS_CLIENT_ID);
  });

  it("refuses a client id next to a certificate", () => {
    expect(
      planProviderSave(INLINE, { credential_id: "client", certificate: "PEM" })
        .error,
    ).toBe(OVH_CLIENT_ID_WITH_CERTIFICATE);
    expect(
      planProviderSave(provider({ certificate_path: "/a.pem" }), {
        credential_id: "client",
      }).error,
    ).toBe(OVH_CLIENT_ID_WITH_CERTIFICATE);
    // Unless the stored certificate path is cleared along.
    expect(
      planProviderSave(provider({ certificate_path: "/a.pem" }), {
        credential_id: "client",
        certificate_path: "",
      }).error,
    ).toBeUndefined();
  });

  it("clears a stored certificate when a client id is set on an inline credential", () => {
    // Core keeps a stored part the request leaves alone, and refuses
    // a certificate next to a client id: the certificate goes as
    // cleared (harmless when none is stored).
    expect(planProviderSave(INLINE, { credential_id: "client" })).toEqual({
      reentry: NO_REENTRY,
      update: { id: "prov-1", credential_id: "client", certificate: "" },
      moveKey: undefined,
    });
    expect(
      planProviderSave(INLINE, {
        credential_id: "client",
        credential: "client-secret",
      }).update,
    ).toEqual({
      id: "prov-1",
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
      planProviderSave(serviceAccount, { credential: "new-secret" }).update,
    ).toMatchObject({ credential: "new-secret", certificate: "" });
    expect(
      planProviderSave(serviceAccount, { name: "renamed" }).update,
    ).toEqual({ id: "prov-1", name: "renamed" });
    // Credential files: nothing inline to clear (a stored certificate
    // path is refused instead).
    expect(
      planProviderSave(provider(), { credential_id: "client" }).update,
    ).toEqual({ id: "prov-1", credential_id: "client" });
  });

  it("clears the stored token endpoint along with the client id", () => {
    const serviceAccount = provider({
      token_path: undefined,
      credential_set: true,
      credential_id: "client",
      auth_endpoint: "https://ca.ovh.com/auth/oauth2/token",
    });
    expect(
      planProviderSave(serviceAccount, { credential_id: "" }).update,
    ).toEqual({ id: "prov-1", credential_id: "", auth_endpoint: "" });
    // Unless the draft sets one, which has nowhere to go.
    expect(
      planProviderSave(serviceAccount, {
        credential_id: "",
        auth_endpoint: "https://us.ovhcloud.com/auth/oauth2/token",
      }).error,
    ).toBe(OVH_TOKEN_ENDPOINT_NEEDS_CLIENT_ID);
  });

  it("sends the client id with its token endpoint, which needs the secret again", () => {
    expect(
      planProviderSave(INLINE, {
        credential_id: "client",
        auth_endpoint: "https://ca.ovh.com/auth/oauth2/token",
      }).error,
    ).toBe(ENDPOINT_REENTRY_ERROR);
    const plan = planProviderSave(INLINE, {
      credential_id: "client",
      auth_endpoint: "https://ca.ovh.com/auth/oauth2/token",
      credential: "client-secret",
    });
    expect(plan.error).toBeUndefined();
    expect(plan.update).toEqual({
      id: "prov-1",
      credential_id: "client",
      auth_endpoint: "https://ca.ovh.com/auth/oauth2/token",
      credential: "client-secret",
      certificate: "",
      certificate_key: undefined,
      encryption_key: undefined,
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
  const bootstrapped = (id: string, encryption_key?: string) =>
    ({ id, encryption_key }) as Types.ProviderRecord;

  it("walks the app key through its providers' bootstrap keys", () => {
    const chain = appKeyLoadChain(
      [
        key("app", { app: true, provider: "p1" }),
        key("boot", { provider: "p2" }),
        key("root", { kind: Types.EncryptionKeyKind.Disk }),
        key("other", { provider: "p3" }),
      ],
      [
        bootstrapped("p1", "boot"),
        bootstrapped("p2", "root"),
        bootstrapped("p3", "root"),
      ],
    );
    expect(chain.appKey?.id).toBe("app");
    expect([...chain.keys]).toEqual(["app", "boot", "root"]);
    expect([...chain.providers]).toEqual(["p1", "p2"]);
  });

  it("is empty without an app key", () => {
    const chain = appKeyLoadChain(
      [key("k", { provider: "p1" })],
      [bootstrapped("p1")],
    );
    expect(chain.appKey).toBeUndefined();
    expect(chain.providers.size).toBe(0);
  });

  it("stops at a row the lists leave out, and on a loop", () => {
    expect([
      ...appKeyLoadChain(
        [key("app", { app: true, provider: "p1" })],
        [bootstrapped("p1", "archived")],
      ).providers,
    ]).toEqual(["p1"]);
    const looped = appKeyLoadChain(
      [key("app", { app: true, provider: "p1" }), key("b", { provider: "p2" })],
      [bootstrapped("p1", "b"), bootstrapped("p2", "app")],
    );
    expect([...looped.providers]).toEqual(["p1", "p2"]);
  });

  it("follows a Split key's parts, and their providers' bootstrap keys", () => {
    const split = { kind: Types.EncryptionKeyKind.Split };
    const chain = appKeyLoadChain(
      [
        key("app", { ...split, app: true, parts: ["memory", "vault"] }),
        key("memory", { kind: Types.EncryptionKeyKind.Memory }),
        key("vault", { provider: "p1" }),
        key("boot", { ...split, parts: ["disk", "unlisted"] }),
        key("disk", { kind: Types.EncryptionKeyKind.Disk }),
        key("other", { provider: "p2" }),
      ],
      [bootstrapped("p1", "boot"), bootstrapped("p2", "disk")],
    );
    expect([...chain.keys]).toEqual(["app", "memory", "vault", "boot", "disk"]);
    expect([...chain.providers]).toEqual(["p1"]);
  });

  it("stops on a loop through parts", () => {
    const split = { kind: Types.EncryptionKeyKind.Split };
    const chain = appKeyLoadChain(
      [
        key("app", { ...split, app: true, parts: ["a", "b"] }),
        key("a", { ...split, parts: ["app", "b"] }),
        key("b", { provider: "p1" }),
      ],
      [bootstrapped("p1", "a")],
    );
    expect([...chain.keys]).toEqual(["app", "a", "b"]);
    expect([...chain.providers]).toEqual(["p1"]);
  });
});

describe("keyLoadChain", () => {
  it("walks from any key, and from none to nothing", () => {
    const keys = [
      { id: "s", kind: Types.EncryptionKeyKind.Split, parts: ["m", "e"] },
      { id: "m", kind: Types.EncryptionKeyKind.Memory },
      { id: "e", kind: Types.EncryptionKeyKind.External, provider: "p1" },
    ] as Types.EncryptionKeyEntity[];
    expect([...keyLoadChain(keys[0], keys, []).keys]).toEqual(["s", "m", "e"]);
    // Without the providers, a provider's bootstrap key is unknown.
    expect([...keyLoadChain(keys[2], keys, undefined).providers]).toEqual([
      "p1",
    ]);
    expect(keyLoadChain(undefined, keys, []).keys.size).toBe(0);
  });
});
