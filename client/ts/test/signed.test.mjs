import assert from "node:assert/strict";
import { createPublicKey, verify as nodeVerify } from "node:crypto";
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

const { CicadaClient, MoghAuth, generateSigningKey, signingKeys } =
  await import("../dist/lib.js");

afterEach(restoreFetch);

const URL = "https://cicada.example";
// The example key of RFC 8410, the cross-language vector's.
const USER_KEY =
  "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC";
const USER_PUBLIC =
  "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=";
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

/** Whether `signature` (base64) is `publicKey`'s (base64 spki) over `message`. */
function verifies(publicKey, message, signature) {
  const key = createPublicKey({
    key: Buffer.from(publicKey, "base64"),
    format: "der",
    type: "spki",
  });
  return nodeVerify(
    null,
    Buffer.from(message),
    key,
    Buffer.from(signature, "base64"),
  );
}

/**
 * Checks the one request sent: signed as `type` by `publicKey`, over
 * `method`, the path after the address and its body, as Core verifies
 * it. Returns the sent request.
 */
async function assertSigned({ type, publicKey, method = "POST", path, body }) {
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
  const message = await MoghAuth.signedMessage({
    host: headers["x-api-host"],
    method,
    pathAndQuery: path,
    timestamp: Number(headers["x-api-timestamp"]),
    nonce: headers["x-api-nonce"],
    body: body ?? "",
  });
  assert.ok(verifies(publicKey, message, headers["x-api-signature"]));
  return sent[0];
}

describe("a signing key client", () => {
  it("signs read / write as the user, for the path Core receives", async () => {
    mockFetch(() => Response.json([]));
    await userClient.read("ListSigningKeys", { limit: 10 });
    await assertSigned({
      type: "User",
      publicKey: USER_PUBLIC,
      path: "/read/ListSigningKeys",
      body: JSON.stringify({ limit: 10 }),
    });

    mockFetch(() => Response.json({}));
    await userClient.write("UpdateSigningKey", { id: "k", enabled: false });
    await assertSigned({
      type: "User",
      publicKey: USER_PUBLIC,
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
    const message = await MoghAuth.signedMessage({
      host: "proxy.example",
      method: "POST",
      pathAndQuery: "/read/GetVersion",
      timestamp: Number(init.headers["x-api-timestamp"]),
      nonce: init.headers["x-api-nonce"],
      body: init.body,
    });
    assert.ok(verifies(USER_PUBLIC, message, init.headers["x-api-signature"]));
  });

  it("knows its public key, and mints no token", async () => {
    assert.equal(await userClient.publicKey(), USER_PUBLIC);
    assert.equal(await deviceClient.publicKey(), device.publicKey);
    await assert.rejects(jwtClient.publicKey(), /signing-key or device/);
    mockFetch(() => Response.json({ token: "T" }));
    await assert.rejects(userClient.createToken(), /api-key/);
    assert.equal(sent.length, 0);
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
      path: "/read/GetEnvironmentEnvFile",
      body: JSON.stringify({ environments: ["app/prod"] }),
    });
  });

  it("onboards with an onboarding key, signing as that key", async () => {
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
      path: "/write/CreateDevice",
      body: JSON.stringify({
        name: "web-1",
        enabled: true,
        public_keys: [device.publicKey],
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
        public_keys: [device.publicKey],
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
      path: "/write/RecoverDevice",
      body: JSON.stringify({ public_key: device.publicKey }),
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
