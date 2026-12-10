import assert from "node:assert/strict";
import { createHash, createPublicKey, verify as nodeVerify } from "node:crypto";
import { afterEach, describe, it } from "node:test";
import {
  mockFetch,
  rejection,
  restoreFetch,
  sent,
  setLocalStorage,
} from "./helpers.mjs";

// Like node without `--localstorage-file`, minus the warning:
// mogh_auth_client reads `localStorage` when it is imported.
setLocalStorage({ value: undefined });

const {
  CicadaClient,
  MoghAuth,
  generateSigningKey,
  hybridPublicKey,
  postQuantumSignaturesSupported,
  signingKeys,
} = await import("../dist/lib.js");

/**
 * How the clients sign here: with both keys (`hybrid`) where the
 * runtime's WebCrypto has ML-DSA-65, with the Ed25519 key alone
 * otherwise.
 */
const SCHEME = (await postQuantumSignaturesSupported()) ? "hybrid" : "ed25519";

afterEach(restoreFetch);

const URL = "https://cicada.example";
// The example key of RFC 8410, the cross-language vector's.
const USER_KEY =
  "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC";
const USER_PUBLIC =
  "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=";
// The fingerprint of its post-quantum (ML-DSA-65) key, as mogh_pki
// derives it (the vector of mogh_pki's README and mogh_ui's tests).
const USER_FINGERPRINT = "LGZTg0UHCkNViPgfYef7dxuKnwTCAN2hye+H65uG+LM=";
const device = await generateSigningKey();
const onboarding = await generateSigningKey();
const recovery = await generateSigningKey();

const userClient = CicadaClient(URL, {
  type: "signing-key",
  params: { privateKey: USER_KEY },
});
const deviceClient = CicadaClient(URL, {
  type: "device",
  params: { privateKey: device.privateKey },
});
const jwtClient = CicadaClient(URL, { type: "jwt", params: { jwt: "jwt-1" } });

/**
 * What the device client registers its key as: `<public key>.<fingerprint>`
 * where the runtime has ML-DSA-65 (it signs with both keys there), the
 * public key alone elsewhere.
 */
const DEVICE_REGISTRATION = device.hybridPublicKey ?? device.publicKey;

/** Whether `signature` (bytes) is `publicKey`'s (base64 spki) over `message`. */
function verifies(publicKey, message, signature) {
  const key = createPublicKey({
    key: Buffer.from(publicKey, "base64"),
    format: "der",
    type: "spki",
  });
  return nodeVerify(null, Buffer.from(message), key, signature);
}

/** The fingerprint of an ML-DSA-65 public key: base64 sha256 of its spki. */
function fingerprintOf(postQuantumPublicKey) {
  return createHash("sha256")
    .update(Buffer.from(postQuantumPublicKey, "base64"))
    .digest("base64");
}

/**
 * How Core verifies a signed request, with node:crypto rather than the
 * client: with `X-API-PQ-PUBLIC-KEY` (signed with both keys), the
 * Ed25519 half and the ML-DSA-65 half of the signature, both over the
 * hybrid message, which names the public key and the fingerprint of
 * the ML-DSA-65 key; without, the Ed25519 signature over the message
 * of the Ed25519 key alone. Returns the scheme it was signed with
 * (`hybrid` / `ed25519`), and the fingerprint of the ML-DSA-65 key.
 */
async function verifySigned(headers, request) {
  const publicKey = headers["x-api-public-key"];
  const signature = Buffer.from(headers["x-api-signature"], "base64");
  const postQuantum = headers["x-api-pq-public-key"];
  if (postQuantum === undefined) {
    assert.ok(
      verifies(publicKey, await MoghAuth.signedMessage(request), signature),
      "the Ed25519 signature verifies",
    );
    return { scheme: "ed25519", fingerprint: undefined };
  }
  const fingerprint = fingerprintOf(postQuantum);
  const message = await MoghAuth.hybridSignedMessage(
    request,
    publicKey,
    fingerprint,
  );
  // 64 Ed25519 bytes, then the ML-DSA-65 signature: 4500 in base64.
  assert.equal(signature.length, 64 + 3309);
  assert.equal(headers["x-api-signature"].length, 4500);
  assert.ok(
    verifies(publicKey, message, signature.subarray(0, 64)),
    "the Ed25519 half verifies",
  );
  assert.ok(
    verifies(postQuantum, message, signature.subarray(64)),
    "the ML-DSA-65 half verifies",
  );
  return { scheme: "hybrid", fingerprint };
}

/** The fingerprint of the post-quantum key of `privateKey`, where the runtime has ML-DSA-65. */
async function fingerprintOfKey(privateKey) {
  return (await signingKeys(privateKey)).postQuantum?.fingerprint;
}

/**
 * Checks the one request sent: signed as `type` by `publicKey` (and,
 * signed with both keys, by the ML-DSA-65 key of `privateKey`), over
 * `method`, the path after the address and its body, as Core verifies
 * it, with both keys where the runtime has ML-DSA-65. Returns the sent
 * request.
 */
async function assertSigned({
  type,
  publicKey,
  privateKey,
  method = "POST",
  path,
  body,
}) {
  assert.equal(sent.length, 1);
  const [{ url, init }] = sent;
  assert.equal(url, `${URL}${path}`);
  assert.equal(init.method, method);
  assert.equal(init.body, body);
  assert.equal(init.redirect, "error");
  assert.equal(init.credentials, "omit");
  const { headers } = init;
  assert.equal(headers["content-type"], "application/json");
  assert.equal(headers["x-api-type"], type);
  assert.equal(headers["x-api-public-key"], publicKey);
  assert.equal(headers["x-api-host"], "cicada.example");
  assert.equal(headers.authorization, undefined);
  assert.equal(headers["x-api-key"], undefined);
  const { scheme, fingerprint } = await verifySigned(headers, {
    host: headers["x-api-host"],
    method,
    pathAndQuery: path,
    timestamp: Number(headers["x-api-timestamp"]),
    nonce: headers["x-api-nonce"],
    body: body ?? "",
  });
  assert.equal(scheme, SCHEME);
  // The ML-DSA-65 key is the signing key's own.
  assert.equal(fingerprint, await fingerprintOfKey(privateKey));
  return sent[0];
}

describe("a signing key client", () => {
  it("signs read / write as the user, for the path Core receives", async () => {
    mockFetch(() => Response.json([]));
    await userClient.read("ListSigningKeys", { limit: 10 });
    await assertSigned({
      type: "User",
      publicKey: USER_PUBLIC,
      privateKey: USER_KEY,
      path: "/read/ListSigningKeys",
      body: JSON.stringify({ limit: 10 }),
    });

    mockFetch(() => Response.json({}));
    await userClient.write("UpdateSigningKey", { id: "k", enabled: false });
    await assertSigned({
      type: "User",
      publicKey: USER_PUBLIC,
      privateKey: USER_KEY,
      path: "/write/UpdateSigningKey",
      body: JSON.stringify({ id: "k", enabled: false }),
    });
  });

  it("signs the auth management requests too", async () => {
    mockFetch(() => Response.json({ user_id: "u" }));
    assert.deepEqual(await userClient.auth.manage("GetUserId", {}), {
      user_id: "u",
    });
    await assertSigned({
      type: "User",
      publicKey: USER_PUBLIC,
      privateKey: USER_KEY,
      path: "/auth/manage/GetUserId",
      body: JSON.stringify({}),
    });
  });

  it("gets the user with a signed GET", async () => {
    mockFetch(() => Response.json({ id: "u" }));
    await userClient.getUser();
    await assertSigned({
      type: "User",
      publicKey: USER_PUBLIC,
      privateKey: USER_KEY,
      method: "GET",
      path: "/user",
      body: undefined,
    });
  });

  it("signs the path after an address with a prefix", async () => {
    const client = CicadaClient("https://proxy.example/cicada/", {
      type: "signing-key",
      params: { privateKey: USER_KEY },
    });
    mockFetch(() => Response.json({ version: "1" }));
    await client.read("GetVersion", {});
    const [{ url, init }] = sent;
    assert.equal(url, "https://proxy.example/cicada/read/GetVersion");
    assert.equal(init.headers["x-api-host"], "proxy.example");
    const { scheme } = await verifySigned(init.headers, {
      host: "proxy.example",
      method: "POST",
      pathAndQuery: "/read/GetVersion",
      timestamp: Number(init.headers["x-api-timestamp"]),
      nonce: init.headers["x-api-nonce"],
      body: init.body,
    });
    assert.equal(scheme, SCHEME);
  });

  it("signs with both keys where the runtime has ML-DSA-65: six headers, about 7 KB", async () => {
    mockFetch(() => Response.json({ version: "1" }));
    await userClient.read("GetVersion", {});
    const headers = sent[0].init.headers;
    const signature = Object.entries(headers).filter(([name]) =>
      name.startsWith("x-api-"),
    );
    if (SCHEME === "ed25519") {
      assert.equal(headers["x-api-pq-public-key"], undefined);
      return;
    }
    assert.deepEqual(signature.map(([name]) => name).sort(), [
      "x-api-host",
      "x-api-nonce",
      "x-api-pq-public-key",
      "x-api-public-key",
      "x-api-signature",
      "x-api-timestamp",
      "x-api-type",
    ]);
    assert.equal(
      fingerprintOf(headers["x-api-pq-public-key"]),
      USER_FINGERPRINT,
    );
    // `name: value\r\n` of the six signature headers.
    const size = signature
      .filter(([name]) => name !== "x-api-type")
      .reduce(
        (total, [name, value]) => total + name.length + value.length + 4,
        0,
      );
    assert.ok(size > 7000 && size < 8000, `${size} bytes`);
  });

  it("knows its public key, and mints a token with a signed request", async () => {
    assert.equal(await userClient.publicKey(), USER_PUBLIC);
    assert.equal(await deviceClient.publicKey(), device.publicKey);
    await assert.rejects(jwtClient.publicKey(), /signing-key or device/);
    await assert.rejects(jwtClient.hybridPublicKey(), /signing-key or device/);
    mockFetch(() => Response.json({ token: "T" }));
    // A device key makes no token (Core refuses it too).
    await assert.rejects(deviceClient.createToken(), /signing-key/);
    assert.equal(sent.length, 0);
    assert.deepEqual(await userClient.createToken({ ttl_seconds: 60 }), {
      token: "T",
    });
    await assertSigned({
      type: "User",
      publicKey: USER_PUBLIC,
      privateKey: USER_KEY,
      path: "/write/CreateApiToken",
      body: JSON.stringify({ ttl_seconds: 60 }),
    });
  });

  it("tells the public key with the fingerprint of its post-quantum key, to register it enrolled", async () => {
    if (SCHEME === "ed25519") {
      // No ML-DSA-65 here: the key can't tell its fingerprint, and is
      // registered as its public key alone.
      await assert.rejects(userClient.hybridPublicKey(), /ML-DSA-65/);
      return;
    }
    const registration = await userClient.hybridPublicKey();
    assert.equal(registration, `${USER_PUBLIC}.${USER_FINGERPRINT}`);
    assert.equal(registration.length, 105);
    assert.equal(
      await deviceClient.hybridPublicKey(),
      `${device.publicKey}.${device.postQuantumFingerprint}`,
    );
    assert.equal(device.hybridPublicKey, await deviceClient.hybridPublicKey());
    // The same as the library's.
    assert.equal(registration, hybridPublicKey(await signingKeys(USER_KEY)));
  });

  it("rejects every request with the reason its key doesn't parse, never the key", async () => {
    const client = CicadaClient(URL, {
      type: "signing-key",
      params: { privateKey: "not a key, and longer than thirty-two bytes" },
    });
    mockFetch(() => Response.json({}));
    for (const call of [
      () => client.read("GetVersion", {}),
      () => client.auth.manage("GetUserId", {}),
    ]) {
      const e = await rejection(call());
      assert.equal(e.status, 1);
      assert.match(e.result.trace[0], /32 characters or less, or pkcs8/);
      assert.ok(!e.result.trace[0].includes("thirty-two"));
    }
    assert.equal(sent.length, 0);
    await assert.rejects(client.publicKey(), /32 characters or less/);
    await assert.rejects(client.hybridPublicKey(), /32 characters or less/);
  });

  it("passes the errors of Core through like the other clients", async () => {
    const result = { error: "Invalid client credentials", trace: ["cause"] };
    mockFetch(() => Response.json(result, { status: 401 }));
    assert.deepEqual(await rejection(userClient.read("GetVersion", {})), {
      status: 401,
      result,
      server: true,
    });
  });
});

describe("a device client", () => {
  it("signs as the device", async () => {
    mockFetch(() => Response.json({ env_file: "A=1\n" }));
    assert.deepEqual(
      await deviceClient.read("GetEnvironmentEnvFile", {
        environments: ["app/prod"],
      }),
      { env_file: "A=1\n" },
    );
    await assertSigned({
      type: "Device",
      publicKey: device.publicKey,
      privateKey: device.privateKey,
      path: "/read/GetEnvironmentEnvFile",
      body: JSON.stringify({ environments: ["app/prod"] }),
    });
  });

  it("onboards with an onboarding key, signing as that key, its own key enrolled", async () => {
    const created = { id: "dev_1", name: "web-1", public_keys: [] };
    mockFetch(() => Response.json(created));
    assert.deepEqual(
      await deviceClient.onboard({
        name: "web-1",
        onboardingKey: onboarding.privateKey,
        cidrWhitelist: ["10.0.0.0/8"],
      }),
      created,
    );
    await assertSigned({
      type: "OnboardingKey",
      publicKey: onboarding.publicKey,
      privateKey: onboarding.privateKey,
      path: "/write/CreateDevice",
      body: JSON.stringify({
        name: "web-1",
        enabled: true,
        // With the fingerprint of its post-quantum key where the
        // runtime has ML-DSA-65: Core takes it enrolled.
        public_keys: [DEVICE_REGISTRATION],
        cidr_whitelist: ["10.0.0.0/8"],
      }),
    });
  });

  it("onboards with a platform token, as a bearer request typed as the onboarding key", async () => {
    mockFetch(() => Response.json({ id: "dev_1" }));
    await deviceClient.onboard({
      name: "web-1",
      onboardingToken: " eyJ.token ",
    });
    const [{ url, init }] = sent;
    assert.equal(url, `${URL}/write/CreateDevice`);
    assert.equal(init.method, "POST");
    assert.equal(
      init.body,
      JSON.stringify({
        name: "web-1",
        enabled: true,
        public_keys: [DEVICE_REGISTRATION],
        cidr_whitelist: [],
      }),
    );
    assert.deepEqual(init.headers, {
      authorization: "Bearer eyJ.token",
      "x-api-type": "OnboardingKey",
      "content-type": "application/json",
    });
    assert.equal(init.redirect, "error");
  });

  it("recovers with a recovery key, signing as that key, with its own key by default", async () => {
    mockFetch(() => Response.json({ id: "dev_1" }));
    await deviceClient.recover({ recoveryKey: recovery.privateKey });
    await assertSigned({
      type: "RecoveryKey",
      publicKey: recovery.publicKey,
      privateKey: recovery.privateKey,
      path: "/write/RecoverDevice",
      // Enrolled, where the runtime has ML-DSA-65.
      body: JSON.stringify({ public_key: DEVICE_REGISTRATION }),
    });

    mockFetch(() => Response.json({ id: "dev_1" }));
    await deviceClient.recover({
      recoveryKey: recovery.privateKey,
      publicKey: "MCowBQYDK2VwAyEAnew=",
    });
    assert.equal(
      sent[0].init.body,
      JSON.stringify({ public_key: "MCowBQYDK2VwAyEAnew=" }),
    );
  });

  it("refuses to onboard or recover as anything but a device, or without a credential", async () => {
    mockFetch(() => Response.json({}));
    await assert.rejects(
      userClient.onboard({ name: "x", onboardingKey: onboarding.privateKey }),
      /device client/,
    );
    await assert.rejects(
      jwtClient.recover({ recoveryKey: recovery.privateKey }),
      /device client/,
    );
    await assert.rejects(
      deviceClient.onboard({ name: "x" }),
      /onboardingKey or an onboardingToken/,
    );
    assert.equal(sent.length, 0);
  });

  it("reports an onboarding key which doesn't parse without sending", async () => {
    mockFetch(() => Response.json({}));
    const e = await rejection(
      deviceClient.onboard({
        name: "x",
        onboardingKey: "file:/etc/onboarding.key",
      }),
    );
    assert.equal(e.status, 1);
    assert.match(e.result.trace[0], /looks like a file path/);
    assert.equal(sent.length, 0);
  });

  it("takes a device key as a person writes it down: raw only at 32 bytes", async () => {
    const short = CicadaClient(URL, {
      type: "device",
      params: { privateKey: "changeme" },
    });
    mockFetch(() => Response.json({}));
    const e = await rejection(short.read("GetVersion", {}));
    assert.equal(e.status, 1);
    assert.match(e.result.trace[0], /shorter than 32 bytes/);
    assert.equal(sent.length, 0);
    // A user's signing key, as the Rust client takes it, pads a short
    // raw value (the forms a key file holds).
    const user = CicadaClient(URL, {
      type: "signing-key",
      params: { privateKey: "changeme" },
    });
    assert.equal(
      await user.publicKey(),
      (await signingKeys("changeme")).publicKey,
    );
  });
});
