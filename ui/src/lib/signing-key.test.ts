import { describe, expect, it } from "vitest";
import {
  draftPublicKey,
  isPrivateKey,
  publicKeyError,
  publicKeyExcerpt,
  publicKeyValue,
  requiredPublicKeyError,
  signingKeySnippet,
} from "./signing-key";

// A throwaway Ed25519 pair (the example key of RFC 8410).
const PRIVATE =
  "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC";
const PUBLIC = "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=";
const PRIVATE_PEM = `-----BEGIN PRIVATE KEY-----\n${PRIVATE}\n-----END PRIVATE KEY-----`;
const PUBLIC_PEM = `-----BEGIN PUBLIC KEY-----\n${PUBLIC}\n-----END PUBLIC KEY-----\n`;
// A throwaway X25519 pair, which Core refuses.
const X25519_PRIVATE =
  "MC4CAQAwBQYDK2VuBCIEIP8bd52uKstjL1QZat+i5Y/aABuKKexAWH2sPRlzXvsA";
const X25519_PUBLIC =
  "MCowBQYDK2VuAyEAwRo9XrP09PWCyhRx4XU6CTS25fUbwYrhYRDHVidVOnw=";
const X25519_PUBLIC_PEM = `-----BEGIN PUBLIC KEY-----\n${X25519_PUBLIC}\n-----END PUBLIC KEY-----\n`;

describe("publicKeyExcerpt", () => {
  it("skips the SPKI header every Ed25519 key shares", () => {
    expect(publicKeyExcerpt(PUBLIC)).toBe("…Gb9ECWmEzf6F…");
  });

  it("keeps a key without the header as is", () => {
    expect(publicKeyExcerpt("abcdefghijklmnop")).toBe("abcdefghijkl…");
    expect(publicKeyExcerpt("short")).toBe("short");
    // A key of another algorithm: its header differs.
    expect(publicKeyExcerpt(X25519_PUBLIC)).toBe("MCowBQYDK2Vu…");
  });
});

describe("isPrivateKey", () => {
  it("knows a private key in base64 and PEM", () => {
    expect(isPrivateKey(PRIVATE)).toBe(true);
    expect(isPrivateKey(` ${PRIVATE}\n`)).toBe(true);
    expect(isPrivateKey(PRIVATE_PEM)).toBe(true);
    expect(isPrivateKey(X25519_PRIVATE)).toBe(true);
    expect(
      isPrivateKey("-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END"),
    ).toBe(true);
  });

  it("passes public keys and other values", () => {
    expect(isPrivateKey(PUBLIC)).toBe(false);
    expect(isPrivateKey(PUBLIC_PEM)).toBe(false);
    expect(isPrivateKey(X25519_PUBLIC)).toBe(false);
    expect(isPrivateKey("not base64 !")).toBe(false);
    expect(isPrivateKey("")).toBe(false);
  });
});

describe("publicKeyError", () => {
  it("lets an empty value through: Core generates the pair", () => {
    expect(publicKeyError("")).toBeNull();
    expect(publicKeyError("  \n")).toBeNull();
  });

  it("takes an Ed25519 public key in base64 or PEM", () => {
    expect(publicKeyError(PUBLIC)).toBeNull();
    expect(publicKeyError(` ${PUBLIC} `)).toBeNull();
    expect(publicKeyError(PUBLIC_PEM)).toBeNull();
  });

  it("refuses a private key before it is sent", () => {
    expect(publicKeyError(PRIVATE)).toMatch(/^This is a private key/);
    expect(publicKeyError(PRIVATE_PEM)).toMatch(/^This is a private key/);
    expect(publicKeyError(X25519_PRIVATE)).toMatch(/^This is a private key/);
  });

  it("tells an X25519 public key that signing keys are Ed25519 keys", () => {
    const message = /^This is an X25519 key: signing keys are Ed25519 keys/;
    expect(publicKeyError(X25519_PUBLIC)).toMatch(message);
    expect(publicKeyError(` ${X25519_PUBLIC}\n`)).toMatch(message);
    expect(publicKeyError(X25519_PUBLIC_PEM)).toMatch(message);
    // A PEM whose line breaks were lost on paste.
    expect(publicKeyError(X25519_PUBLIC_PEM.replace(/\n/g, ""))).toMatch(
      message,
    );
  });

  it("names what the key is for, and needs one where a form does", () => {
    expect(publicKeyError(X25519_PUBLIC, "device")).toMatch(
      /^This is an X25519 key: device keys are Ed25519 keys/,
    );
    expect(requiredPublicKeyError(PUBLIC, "device")).toBeNull();
    expect(requiredPublicKeyError(PUBLIC_PEM, "device")).toBeNull();
    expect(requiredPublicKeyError("  ", "device")).toBe(
      "A public key is required",
    );
    // 60 characters which are no key.
    expect(requiredPublicKeyError("a".repeat(60), "device")).toMatch(
      /^Not an Ed25519 public key/,
    );
    expect(requiredPublicKeyError(X25519_PUBLIC, "onboarding key")).toMatch(
      /onboarding keys are Ed25519 keys/,
    );
  });

  it("says what to do by whose key it is", () => {
    // openssl is for the pair a user makes: a device makes its own,
    // and Core the one of an onboarding key.
    expect(publicKeyError(X25519_PUBLIC)).toMatch(/openssl genpkey/);
    expect(publicKeyError(PRIVATE)).toMatch(/openssl pkey/);
    for (const of of ["device", "onboarding key"] as const) {
      for (const key of [X25519_PUBLIC, PRIVATE, PRIVATE_PEM]) {
        expect(publicKeyError(key, of)).not.toMatch(/openssl|cicada\.key/);
      }
    }
    expect(publicKeyError(X25519_PUBLIC, "device")).toMatch(/recovery key/);
    expect(publicKeyError(PRIVATE, "device")).toMatch(
      /^This is a private key, which never leaves the device/,
    );
    expect(publicKeyError(X25519_PUBLIC, "onboarding key")).toMatch(
      /Create a new onboarding key/,
    );
  });

  it("refuses a PEM of another key than an Ed25519 public key", () => {
    const rsa =
      "-----BEGIN PUBLIC KEY-----\nMFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAK\n-----END PUBLIC KEY-----";
    expect(publicKeyError(rsa)).toMatch(/^Not an Ed25519 public key/);
    expect(publicKeyError("-----BEGIN PUBLIC KEY-----")).toMatch(
      /^Not an Ed25519 public key/,
    );
  });

  it("refuses what can't be an Ed25519 public key", () => {
    // A raw (32 characters or fewer) private key.
    expect(publicKeyError("hunter2")).toMatch(/^Not an Ed25519 public key/);
    expect(publicKeyError("-----BEGIN CERTIFICATE-----\nAAAA\n-----END")).toBe(
      "Expected a PEM PUBLIC KEY",
    );
  });
});

describe("publicKeyValue", () => {
  it("is the base64 SPKI Core stores", () => {
    expect(publicKeyValue(PUBLIC)).toBe(PUBLIC);
    expect(publicKeyValue(`  ${PUBLIC}\n`)).toBe(PUBLIC);
    expect(publicKeyValue(PUBLIC_PEM)).toBe(PUBLIC);
    expect(publicKeyValue(`\n${PUBLIC_PEM}\n`)).toBe(PUBLIC);
    expect(publicKeyValue("")).toBe("");
  });

  it("reads a PEM whose line breaks were lost", () => {
    // What a single line field makes of a pasted .pub file: the
    // lines joined, or a space in place of each break.
    for (const pasted of [
      PUBLIC_PEM.replace(/\n/g, ""),
      PUBLIC_PEM.replace(/\n/g, " "),
      PUBLIC_PEM.replace(/\n/g, "\r\n"),
    ]) {
      expect(publicKeyValue(pasted)).toBe(PUBLIC);
      expect(publicKeyError(pasted)).toBeNull();
      expect(requiredPublicKeyError(pasted, "device")).toBeNull();
    }
  });

  it("leaves what is no PEM public key as it is, for Core to refuse", () => {
    expect(publicKeyValue(" hunter2 ")).toBe("hunter2");
    expect(publicKeyValue(X25519_PUBLIC)).toBe(X25519_PUBLIC);
  });
});

describe("signingKeySnippet", () => {
  const keys = {
    address: "https://cicada.test",
    privateKey: PRIVATE,
  };

  it("exports the environment clients read", () => {
    expect(signingKeySnippet("Environment", keys)).toBe(
      [
        'CICADA_ADDRESS="https://cicada.test"',
        `CICADA_SIGNING_KEY="${PRIVATE}"`,
      ].join("\n"),
    );
  });

  it("reads a brought pair's private key from its file", () => {
    const snippet = signingKeySnippet("Environment", {
      address: "https://cicada.test",
    });
    expect(snippet).toContain('CICADA_SIGNING_KEY="$(cat cicada.key)"');
  });

  it("writes the Terraform provider block, never the private key", () => {
    const snippet = signingKeySnippet("Terraform", keys);
    expect(snippet).toContain('address         = "https://cicada.test"');
    expect(snippet).toContain("signing_key     = var.cicada_signing_key");
    expect(snippet).not.toContain(PRIVATE);
    expect(
      signingKeySnippet("Terraform", { address: "https://cicada.test" }),
    ).toContain('signing_key     = file("cicada.key")');
  });
});

describe("draftPublicKey", () => {
  // The example Ed25519 pair of RFC 8410.
  const PRIVATE =
    "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC";
  const PUBLIC = "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=";

  it("keeps a public key, as pasted", () => {
    expect(draftPublicKey(PUBLIC, "signing key")).toBe(PUBLIC);
    const pem = `-----BEGIN PUBLIC KEY-----\n${PUBLIC}\n-----END PUBLIC KEY-----`;
    expect(draftPublicKey(pem, "device")).toBe(pem);
    expect(draftPublicKey("", "device")).toBe("");
  });

  it("keeps nothing of a private key, or of what is no key yet", () => {
    expect(draftPublicKey(PRIVATE, "signing key")).toBe("");
    expect(
      draftPublicKey(
        `-----BEGIN PRIVATE KEY-----\n${PRIVATE}\n-----END PRIVATE KEY-----`,
        "device",
      ),
    ).toBe("");
    expect(draftPublicKey("MCowBQYDK2Vw", "device")).toBe("");
  });
});
