import { describe, expect, it } from "vitest";
import {
  apiKeyIdError,
  apiSecretError,
  cicadaCredentialError,
  cicadaEndpointError,
  httpEndpointWarning,
  MAX_API_KEY_PART_LENGTH,
  onboardingPrivateKeyError,
  onboardingPrivateKeyValue,
  planCicadaAuth,
  signingKeyError,
} from "./cicada";

/** A PKCS#8 v1 Ed25519 private key (base64 der, as Core's Create
 * Signing Key returns it): the example key of RFC 8410. */
const PRIVATE =
  "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC";
/** The same key as PKCS#8 v2 (carrying the public key too). */
const PRIVATE_V2 =
  "MFECAQEwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhCgSEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=";
const PUBLIC = "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=";
/** An X25519 PKCS#8 key, which Core refuses, and its
 * public key. */
const X25519 =
  "MC4CAQAwBQYDK2VuBCIEIP8bd52uKstjL1QZat+i5Y/aABuKKexAWH2sPRlzXvsA";
const X25519_PUBLIC =
  "MCowBQYDK2VuAyEAwRo9XrP09PWCyhRx4XU6CTS25fUbwYrhYRDHVidVOnw=";

const pem = (label: string, body: string) =>
  `-----BEGIN ${label}-----\n${body}\n-----END ${label}-----\n`;

describe("apiKeyIdError", () => {
  it.each(["K_abc123_K", "K_test_token_key_K", " K_x_K ", "K___K"])(
    "accepts %j",
    (id) => expect(apiKeyIdError(id)).toBeNull(),
  );

  it.each([
    "",
    "   ",
    "K__K",
    "role-id",
    "K_bad-char_K",
    "S_abc_S",
    "K_abc",
    `K_${"a".repeat(MAX_API_KEY_PART_LENGTH)}_K`,
  ])("refuses %j", (id) => expect(apiKeyIdError(id)).not.toBeNull());
});

describe("apiSecretError", () => {
  it("accepts a secret", () => {
    expect(apiSecretError(" S_def456_S\n")).toBeNull();
  });

  it.each(["K_abc_K:S_secret123_S", "K_abcKS_x_S", "K_abc_KS_secret_S"])(
    "points a whole key %j at the key field",
    (value) => expect(apiSecretError(value)).toMatch(/goes in its own field/),
  );

  it.each(["hunter2hunter2", "S_with space_S", "S__S", PRIVATE])(
    "refuses %j without repeating it",
    (value) => {
      const error = apiSecretError(value);
      expect(error).toMatch(/S_…_S/);
      expect(error).not.toContain(value);
    },
  );
});

describe("signingKeyError", () => {
  it.each([
    ["base64 der", PRIVATE],
    ["PKCS#8 v2", PRIVATE_V2],
    ["PEM", pem("PRIVATE KEY", PRIVATE)],
    // A browser strips the line breaks of a paste into an input.
    ["one line PEM", pem("PRIVATE KEY", PRIVATE).replace(/\n/g, "")],
    ["space separated PEM", pem("PRIVATE KEY", PRIVATE).replace(/\n/g, " ")],
  ])("accepts %s", (_, value) => expect(signingKeyError(value)).toBeNull());

  it.each([
    ["a raw key", "shortkey", /raw key/],
    ["a 32 character raw key", "a".repeat(32), /raw key/],
    ["a public key PEM", pem("PUBLIC KEY", PUBLIC), /public key/],
    ["a public key", PUBLIC, /public key/],
    ["an X25519 public key", X25519_PUBLIC, /public key/],
    ["an EC key", pem("EC PRIVATE KEY", PRIVATE), /PKCS#8 Ed25519/],
    ["an encrypted key", pem("ENCRYPTED PRIVATE KEY", PRIVATE), /PKCS#8/],
    // A signing key from before: a new one is needed.
    ["an X25519 key", X25519, /Ed25519 keys\..*new signing key/],
    [
      "an X25519 key PEM",
      pem("PRIVATE KEY", X25519),
      /Ed25519 keys\..*new signing key/,
    ],
    ["not base64", "!".repeat(48), /Not an Ed25519/],
    ["an api key", "K_abc_K:S_secret_S", /API key/],
    ["an api secret", "S_secret123456789012345678901234567_S", /API key/],
  ])("refuses %s", (_, value, message) => {
    const error = signingKeyError(value);
    expect(error).toMatch(message);
    expect(error).not.toContain(value.trim());
  });
});

describe("cicadaCredentialError", () => {
  it("checks the credential for the auth mode", () => {
    expect(cicadaCredentialError("S_abc_S", "ApiKey")).toBeNull();
    expect(cicadaCredentialError(PRIVATE, "ApiKey")).not.toBeNull();
    expect(cicadaCredentialError(PRIVATE, "SigningKey")).toBeNull();
    expect(cicadaCredentialError("S_abc_S", "SigningKey")).not.toBeNull();
  });
});

describe("cicadaEndpointError", () => {
  it.each([
    "https://cicada.example.com",
    " https://cicada.example.com/ ",
    "https://cicada.example.com:8443",
    // Behind a proxy stripping a path prefix.
    "https://example.com/cicada",
    // Plain http, for secret and filesystem providers alike (warned
    // of, see httpEndpointWarning).
    "http://cicada.internal",
    " HTTP://cicada.internal:8120/cicada",
  ])("accepts %j", (endpoint) => {
    expect(cicadaEndpointError(endpoint)).toBeNull();
  });

  it.each([
    ["", /address/],
    ["/srv/cicada", /url/],
    ["file:///srv/cicada", /never a local path/],
    ["ftp://cicada.example.com", /https/],
    ["https://user:pw@cicada.example.com", /user or password/],
    ["https://cicada.example.com/?q=1", /query/],
    ["https://cicada.example.com/?", /query/],
    ["https://cicada.example.com/#f", /fragment/],
  ])("refuses %j", (endpoint, message) => {
    expect(cicadaEndpointError(endpoint)).toMatch(message);
  });
});

describe("httpEndpointWarning", () => {
  it("warns of plain http, per auth mode", () => {
    expect(
      httpEndpointWarning("https://c.test", "ApiKey", "secret"),
    ).toBeNull();
    expect(httpEndpointWarning("http://c.test", "ApiKey", "secret")).toMatch(
      /API secret, the API tokens and the secret values/,
    );
    const signing = httpEndpointWarning(
      " HTTP://c.test",
      "SigningKey",
      "secret",
    );
    expect(signing).toMatch(/secret values/);
    expect(signing).not.toMatch(/API secret/);
  });

  it("names the file contents for filesystem providers", () => {
    expect(
      httpEndpointWarning("https://c.test", "SigningKey", "filesystem"),
    ).toBeNull();
    const apiKey = httpEndpointWarning("http://c.test", "ApiKey", "filesystem");
    expect(apiKey).toMatch(/API secret, the API tokens and the file contents/);
    expect(apiKey).not.toMatch(/secret values/);
    const signing = httpEndpointWarning(
      "http://c.test",
      "SigningKey",
      "filesystem",
    );
    expect(signing).toMatch(/the file contents travel unencrypted/);
    expect(signing).not.toMatch(/API secret/);
  });

  it("names the workload identity token with a workload identity", () => {
    expect(
      httpEndpointWarning("http://cicada.test", "Identity", "secret"),
    ).toBe(
      "Plain http: the workload identity token, the API tokens and the secret values travel unencrypted, and responses can be forged. Use https.",
    );
    expect(
      httpEndpointWarning("https://cicada.test", "Identity", "filesystem"),
    ).toBeNull();
  });
});

describe("planCicadaAuth", () => {
  it("keeps the stored auth without a draft", () => {
    expect(planCicadaAuth("K_a_K", undefined, undefined)).toEqual({
      mode: "ApiKey",
      credential_id: undefined,
      changed: false,
    });
    expect(planCicadaAuth(undefined, undefined, undefined)).toEqual({
      mode: "SigningKey",
      credential_id: undefined,
      changed: false,
    });
  });

  it("clears the api key to switch to signing key auth", () => {
    expect(planCicadaAuth("K_a_K", "SigningKey", "K_a_K")).toEqual({
      mode: "SigningKey",
      credential_id: "",
      changed: true,
    });
  });

  it("sets an api key to switch to api key auth", () => {
    expect(planCicadaAuth(null, "ApiKey", " K_b_K ")).toEqual({
      mode: "ApiKey",
      credential_id: "K_b_K",
      changed: true,
    });
  });

  it("sees another api key as a change, the same one as none", () => {
    expect(planCicadaAuth("K_a_K", undefined, "K_b_K")).toMatchObject({
      credential_id: "K_b_K",
      changed: true,
    });
    expect(planCicadaAuth("K_a_K", "ApiKey", " K_a_K")).toMatchObject({
      credential_id: undefined,
      changed: false,
    });
  });

  it("needs a valid api key in api key mode", () => {
    // A switch from signing key auth is a change from the start.
    expect(planCicadaAuth(null, "ApiKey", undefined)).toMatchObject({
      changed: true,
      error: expect.stringMatching(/Enter the remote API key/),
    });
    expect(planCicadaAuth("K_a_K", undefined, "K_b")).toMatchObject({
      changed: true,
      error: expect.stringMatching(/K_…_K/),
    });
    expect(planCicadaAuth("K_a_K", undefined, "").error).toMatch(
      /Enter the remote API key/,
    );
    expect(planCicadaAuth("K_a_K", undefined, "role").error).toMatch(/K_…_K/);
  });
});

describe("onboardingPrivateKeyError", () => {
  /** Core's refusal of a chosen onboarding key (INVALID_CHOSEN_KEY in
   * bin/core/src/api/write/onboarding_key.rs), word for word. */
  const CORE_REFUSAL =
    "Invalid onboarding private key: give an Ed25519 private key as PKCS#8 (PEM or base64 DER) or exactly 32 raw bytes, or leave it empty to have one generated";

  it.each([
    ["nothing (Core generates the key)", ""],
    ["only whitespace (Core generates the key)", "  "],
    ["a raw key of exactly 32 bytes", "O_abcdefghijklmnopqrstuvwxyz12_O"],
    // 16 characters, 32 bytes: Core counts bytes.
    ["32 raw bytes in 16 characters", "é".repeat(16)],
    // One in 64 of the raw keys `openssl rand -base64 24` prints.
    ["a random raw key starting with /", "/x3Kq9ZmT0pW2rLs8vNcYb4hJd7gFe6A"],
    ["base64 PKCS#8", PRIVATE],
    ["base64 PKCS#8 with a trailing line break", `${PRIVATE}\n`],
    ["PKCS#8 v2", PRIVATE_V2],
    ["a PEM", pem("PRIVATE KEY", PRIVATE)],
    [
      "a PEM which lost its line breaks",
      pem("PRIVATE KEY", PRIVATE).replace(/\n/g, ""),
    ],
  ])("accepts %s", (_, value) =>
    expect(onboardingPrivateKeyError(value)).toBeNull(),
  );

  it.each([
    // Zero padded into the seed, a phrase anyone can guess.
    ["a short raw key", "prod"],
    ["31 raw bytes", "O_abcdefghijklmnopqrstuvwxyz1_O"],
    // 17 characters, 34 bytes: no PKCS#8 key either.
    ["33 bytes or more which are no key", "é".repeat(17)],
    ["32 raw bytes and a line break", "O_abcdefghijklmnopqrstuvwxyz12_O\n"],
    ["the all-zero key", "\0".repeat(32)],
    // Exactly 32 bytes, but the path of a key file (Core reads none).
    ["an absolute path", "/etc/cicada/keys/onboarding-0001"],
    ["a path ending like a key file", "/run/secrets/cicada-onboard.priv"],
    ["a file: path", "file:/etc/cicada/onboarding-0001"],
    ["a FILE: path", "FILE:/etc/cicada/onboarding-0001"],
    ["a relative path", "./keys/cicada-onboarding-key-001"],
    ["a home path", "~/.cicada/keys/onboarding-key-01"],
    ["a Windows path", "C:\\keys\\cicada\\onboarding-key001"],
    ["a key file name", "cicada-fleet-onboarding-0001.KEY"],
    // Base64, but without a digit: a path rather than a random key.
    ["a / value reading as no random key", "/abcdefghijklmnopqrstuvwxyzABCDE"],
    // Base64 Core's decoder refuses (the last character's unused
    // bits are set): a path.
    ["a / value of loose base64", "/x3Kq9ZmT0pW2rLs8vNcYb4hJd7gFeB="],
  ])("refuses %s as Core does", (_, value) =>
    expect(onboardingPrivateKeyError(value)).toBe(CORE_REFUSAL),
  );

  it.each([
    ["a public key", PUBLIC, /public key/],
    ["a PEM public key", pem("PUBLIC KEY", PUBLIC), /public key/],
    ["another PEM", pem("CERTIFICATE", PRIVATE), /-----BEGIN PRIVATE KEY-----/],
    ["an X25519 key", X25519, /X25519/],
    ["a long value which is no key", "x".repeat(33), /^Invalid onboarding/],
  ])("refuses %s", (_, value, error) =>
    expect(onboardingPrivateKeyError(value)).toMatch(error),
  );

  it("never repeats the value it refuses", () => {
    for (const value of ["prod", "/etc/cicada/keys/onboarding-0001"]) {
      expect(onboardingPrivateKeyError(value)).not.toContain(value);
    }
  });

  it("sends a PEM as its body, anything else as typed", () => {
    expect(onboardingPrivateKeyValue(pem("PRIVATE KEY", PRIVATE))).toBe(
      PRIVATE,
    );
    expect(onboardingPrivateKeyValue(" raw key ")).toBe(" raw key ");
    expect(onboardingPrivateKeyValue(PRIVATE)).toBe(PRIVATE);
  });
});
