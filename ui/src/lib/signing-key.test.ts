import { publicKeyError } from "mogh_ui";
import { describe, expect, it } from "vitest";
import {
  draftPublicKey,
  KEY_HINTS,
  requiredPublicKeyError,
  signingKeySnippet,
} from "./signing-key";

// The checks themselves are mogh_ui's (and tested there): these
// tests cover what Cicada tells about each key, and its own helpers.

// A throwaway Ed25519 pair (the example key of RFC 8410).
const PRIVATE =
  "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC";
const PUBLIC = "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=";
const PRIVATE_PEM = `-----BEGIN PRIVATE KEY-----\n${PRIVATE}\n-----END PRIVATE KEY-----`;
const PUBLIC_PEM = `-----BEGIN PUBLIC KEY-----\n${PUBLIC}\n-----END PUBLIC KEY-----\n`;
// A throwaway X25519 public key, which Core refuses.
const X25519_PUBLIC =
  "MCowBQYDK2VuAyEAwRo9XrP09PWCyhRx4XU6CTS25fUbwYrhYRDHVidVOnw=";

describe("KEY_HINTS", () => {
  it("names Cicada's key file for a user's own pair", () => {
    expect(publicKeyError(X25519_PUBLIC, KEY_HINTS.signingKey)).toMatch(
      /^This is an X25519 key: signing keys are Ed25519 keys.*openssl genpkey -algorithm ed25519 -out cicada\.key$/,
    );
    expect(publicKeyError(PRIVATE, KEY_HINTS.signingKey)).toMatch(
      /^This is a private key.*openssl pkey -in cicada\.key -pubout$/,
    );
  });

  it("says what to do by whose key it is", () => {
    // openssl is for the pair a user makes: a device makes its own,
    // and Core the one of an onboarding key.
    for (const hints of [KEY_HINTS.device, KEY_HINTS.onboardingKey]) {
      for (const key of [X25519_PUBLIC, PRIVATE, PRIVATE_PEM]) {
        expect(publicKeyError(key, hints)).not.toMatch(/openssl|cicada\.key/);
      }
    }
    expect(publicKeyError(X25519_PUBLIC, KEY_HINTS.device)).toMatch(
      /^This is an X25519 key: device keys are Ed25519 keys.*recovery key$/,
    );
    expect(publicKeyError(PRIVATE, KEY_HINTS.device)).toMatch(
      /^This is a private key, which never leaves the device/,
    );
    expect(publicKeyError(X25519_PUBLIC, KEY_HINTS.onboardingKey)).toMatch(
      /onboarding keys are Ed25519 keys. Create a new onboarding key$/,
    );
  });
});

describe("KEY_HINTS of a fingerprint", () => {
  // The fingerprint of the post-quantum key of PUBLIC.
  const FINGERPRINT = "LGZTg0UHCkNViPgfYef7dxuKnwTCAN2hye+H65uG+LM=";

  it("takes a key with the fingerprint of its post-quantum key", () => {
    for (const hints of Object.values(KEY_HINTS)) {
      expect(publicKeyError(`${PUBLIC}.${FINGERPRINT}`, hints)).toBeNull();
    }
  });

  it("says where the fingerprint of a device's key is", () => {
    expect(publicKeyError(`${PUBLIC}.x`, KEY_HINTS.device)).toMatch(
      /Paste the whole Public Key the device logs when it starts, or the public key alone if Cicada does not require post-quantum signatures$/,
    );
    for (const hints of [KEY_HINTS.signingKey, KEY_HINTS.onboardingKey]) {
      expect(publicKeyError(`${PUBLIC}.x`, hints)).toMatch(
        /as the client holding the private key prints it/,
      );
    }
  });

  it("refuses the SHA-256 of nothing, a recipe's output without ML-DSA-65", () => {
    for (const hints of Object.values(KEY_HINTS)) {
      expect(
        publicKeyError(
          `${PUBLIC}.47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=`,
          hints,
        ),
      ).toMatch(/SHA-256 of nothing/);
    }
  });
});

describe("requiredPublicKeyError", () => {
  it("needs a key, and checks it", () => {
    expect(requiredPublicKeyError(PUBLIC, KEY_HINTS.device)).toBeNull();
    expect(requiredPublicKeyError(PUBLIC_PEM, KEY_HINTS.device)).toBeNull();
    expect(requiredPublicKeyError("  ", KEY_HINTS.device)).toBe(
      "A public key is required",
    );
    // 60 characters which are no key.
    expect(requiredPublicKeyError("a".repeat(60), KEY_HINTS.device)).toMatch(
      /^Not an Ed25519 public key/,
    );
    expect(requiredPublicKeyError(X25519_PUBLIC, KEY_HINTS.onboardingKey)).toBe(
      KEY_HINTS.onboardingKey.x25519,
    );
  });

  it("takes a PEM whose line breaks were lost", () => {
    // What a single line field makes of a pasted .pub file.
    for (const pasted of [
      PUBLIC_PEM.replace(/\n/g, ""),
      PUBLIC_PEM.replace(/\n/g, " "),
      PUBLIC_PEM.replace(/\n/g, "\r\n"),
    ]) {
      expect(requiredPublicKeyError(pasted, KEY_HINTS.device)).toBeNull();
    }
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
  it("keeps a public key, as pasted", () => {
    expect(draftPublicKey(PUBLIC, KEY_HINTS.signingKey)).toBe(PUBLIC);
    expect(draftPublicKey(PUBLIC_PEM, KEY_HINTS.device)).toBe(PUBLIC_PEM);
    expect(draftPublicKey("", KEY_HINTS.device)).toBe("");
  });

  it("keeps nothing of a private key, or of what is no key yet", () => {
    expect(draftPublicKey(PRIVATE, KEY_HINTS.signingKey)).toBe("");
    expect(draftPublicKey(PRIVATE_PEM, KEY_HINTS.device)).toBe("");
    expect(draftPublicKey("MCowBQYDK2Vw", KEY_HINTS.device)).toBe("");
  });
});
