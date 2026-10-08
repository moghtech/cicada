import { describe, expect, it } from "vitest";
import {
  apiKeyIdError,
  apiSecretError,
  cicadaCredentialError,
  cicadaEndpointError,
  httpEndpointWarning,
  looksLikeSecret,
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

describe("looksLikeSecret", () => {
  it.each([
    ["an api secret", "S_secret_S"],
    ["a whole api key", "K_abc_K:S_secret_S"],
    ["a concatenated api key", "K_abc_KS_secret_S"],
    ["a private key", PRIVATE],
    ["a private key PEM", pem("PRIVATE KEY", PRIVATE)],
    ["a one line PEM", pem("PRIVATE KEY", PRIVATE).replace(/\n/g, "")],
    ["any PEM block", pem("EC PRIVATE KEY", PRIVATE)],
    // Not a signing key's anymore, but a private key all the same.
    ["an X25519 private key", X25519],
  ])("flags %s", (_, value) => expect(looksLikeSecret(value)).toBe(true));

  it.each([
    ["nothing", ""],
    ["an api key id", "K_abc_K"],
    ["a partial api key id", "K_ab"],
    ["a Vault role id", "4a1c2b3d-5e6f-7a8b-9c0d-1e2f3a4b5c6d"],
    [
      "a Barbican application credential id",
      "a3f5e6c7d8b94c0e8f1a2b3c4d5e6f70",
    ],
  ])("passes %s", (_, value) => expect(looksLikeSecret(value)).toBe(false));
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
  it.each([
    ["nothing (Core generates the key)", ""],
    ["a raw key", "O_abcdefghijklmnopqrstuvwxyz12_O"],
    ["a short raw key", "fleet"],
    ["base64 PKCS#8", PRIVATE],
    ["PKCS#8 v2", PRIVATE_V2],
    ["a PEM", pem("PRIVATE KEY", PRIVATE)],
    [
      "a PEM which lost its line breaks",
      pem("PRIVATE KEY", PRIVATE).replace(/\n/g, ""),
    ],
  ])("accepts %s", (_, value) =>
    expect(onboardingPrivateKeyError(value)).toBeNull(),
  );

  it("measures a raw key in bytes, as Core does", () => {
    // 17 characters, 34 bytes.
    expect(onboardingPrivateKeyError("é".repeat(17))).not.toBeNull();
  });

  it.each([
    ["a public key", PUBLIC, /public key/],
    ["a PEM public key", pem("PUBLIC KEY", PUBLIC), /public key/],
    ["another PEM", pem("CERTIFICATE", PRIVATE), /-----BEGIN PRIVATE KEY-----/],
    ["an X25519 key", X25519, /X25519/],
    [
      "a long value which is no key",
      "x".repeat(33),
      /Not an Ed25519 private key/,
    ],
  ])("refuses %s", (_, value, error) =>
    expect(onboardingPrivateKeyError(value)).toMatch(error),
  );

  it("sends a PEM as its body, anything else as typed", () => {
    expect(onboardingPrivateKeyValue(pem("PRIVATE KEY", PRIVATE))).toBe(
      PRIVATE,
    );
    expect(onboardingPrivateKeyValue(" raw key ")).toBe(" raw key ");
    expect(onboardingPrivateKeyValue(PRIVATE)).toBe(PRIVATE);
  });
});
