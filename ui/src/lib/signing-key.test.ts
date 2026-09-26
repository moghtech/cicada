import { describe, expect, it } from "vitest";
import {
  isPrivateKey,
  publicKeyError,
  publicKeyExcerpt,
  signingKeySnippet,
} from "./signing-key";

// A throwaway X25519 pair (the cross-language signature vector's).
const PRIVATE =
  "MC4CAQAwBQYDK2VuBCIEIP8bd52uKstjL1QZat+i5Y/aABuKKexAWH2sPRlzXvsA";
const PUBLIC = "MCowBQYDK2VuAyEAwRo9XrP09PWCyhRx4XU6CTS25fUbwYrhYRDHVidVOnw=";
const PRIVATE_PEM = `-----BEGIN PRIVATE KEY-----\n${PRIVATE}\n-----END PRIVATE KEY-----`;
const PUBLIC_PEM = `-----BEGIN PUBLIC KEY-----\n${PUBLIC}\n-----END PUBLIC KEY-----\n`;

describe("publicKeyExcerpt", () => {
  it("skips the SPKI header every X25519 key shares", () => {
    expect(publicKeyExcerpt(PUBLIC)).toBe("…wRo9XrP09PWC…");
  });

  it("keeps a key without the header as is", () => {
    expect(publicKeyExcerpt("abcdefghijklmnop")).toBe("abcdefghijkl…");
    expect(publicKeyExcerpt("short")).toBe("short");
  });
});

describe("isPrivateKey", () => {
  it("knows a private key in base64 and PEM", () => {
    expect(isPrivateKey(PRIVATE)).toBe(true);
    expect(isPrivateKey(` ${PRIVATE}\n`)).toBe(true);
    expect(isPrivateKey(PRIVATE_PEM)).toBe(true);
    expect(
      isPrivateKey("-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END"),
    ).toBe(true);
  });

  it("passes public keys and other values", () => {
    expect(isPrivateKey(PUBLIC)).toBe(false);
    expect(isPrivateKey(PUBLIC_PEM)).toBe(false);
    expect(isPrivateKey("not base64 !")).toBe(false);
    expect(isPrivateKey("")).toBe(false);
  });
});

describe("publicKeyError", () => {
  it("lets an empty value through: Core generates the pair", () => {
    expect(publicKeyError("")).toBeNull();
    expect(publicKeyError("  \n")).toBeNull();
  });

  it("takes an X25519 public key in base64 or PEM", () => {
    expect(publicKeyError(PUBLIC)).toBeNull();
    expect(publicKeyError(` ${PUBLIC} `)).toBeNull();
    expect(publicKeyError(PUBLIC_PEM)).toBeNull();
  });

  it("refuses a private key before it is sent", () => {
    expect(publicKeyError(PRIVATE)).toMatch(/^This is a private key/);
    expect(publicKeyError(PRIVATE_PEM)).toMatch(/^This is a private key/);
  });

  it("refuses what can't be an X25519 public key", () => {
    // A raw (32 characters or fewer) private key, an Ed25519 key.
    expect(publicKeyError("hunter2")).toMatch(/^Not an X25519 public key/);
    expect(
      publicKeyError(
        "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=",
      ),
    ).toMatch(/^Not an X25519 public key/);
    expect(publicKeyError("-----BEGIN CERTIFICATE-----\nAAAA\n-----END")).toBe(
      "Expected a PEM PUBLIC KEY",
    );
  });
});

describe("signingKeySnippet", () => {
  const keys = {
    address: "https://cicada.test",
    privateKey: PRIVATE,
    corePublicKey: PUBLIC,
  };

  it("exports the environment clients read", () => {
    expect(signingKeySnippet("Environment", keys)).toBe(
      [
        'export CICADA_ADDRESS="https://cicada.test"',
        `export CICADA_SIGNING_KEY="${PRIVATE}"`,
        `export CICADA_CORE_PUBLIC_KEY="${PUBLIC}"`,
      ].join("\n"),
    );
  });

  it("reads a brought pair's private key from its file", () => {
    const snippet = signingKeySnippet("Environment", {
      address: "https://cicada.test",
    });
    expect(snippet).toContain('CICADA_SIGNING_KEY="$(cat cicada.key)"');
    expect(snippet).not.toContain("CICADA_CORE_PUBLIC_KEY");
  });

  it("writes the Terraform provider block, never the private key", () => {
    const snippet = signingKeySnippet("Terraform", keys);
    expect(snippet).toContain('address         = "https://cicada.test"');
    expect(snippet).toContain("signing_key     = var.cicada_signing_key");
    expect(snippet).toContain(`core_public_key = "${PUBLIC}"`);
    expect(snippet).not.toContain(PRIVATE);
    expect(
      signingKeySnippet("Terraform", { address: "https://cicada.test" }),
    ).toContain('signing_key     = file("cicada.key")');
  });
});
