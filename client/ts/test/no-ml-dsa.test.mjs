// A device client in a runtime whose WebCrypto has no ML-DSA-65 (eg.
// node before 24.7): requests are signed with the Ed25519 key alone.
// Its own file, so its own process: mogh_auth_client finds out once
// whether the runtime has ML-DSA-65.
import assert from "node:assert/strict";
import { afterEach, describe, it } from "node:test";
import {
  mockFetch,
  rejection,
  restoreFetch,
  sent,
  setLocalStorage,
} from "./helpers.mjs";

setLocalStorage({ value: undefined });

const { subtle } = globalThis.crypto;
for (const method of ["importKey", "generateKey"]) {
  const real = subtle[method].bind(subtle);
  subtle[method] = async (...args) => {
    const algorithm = args.find((arg) => /^ML-DSA/.test(arg?.name ?? arg));
    if (algorithm || args[0] === "raw-seed") {
      throw new DOMException(
        "Unrecognized algorithm name",
        "NotSupportedError",
      );
    }
    return await real(...args);
  };
}

const { CicadaClient, generateSigningKey, postQuantumSignaturesSupported } =
  await import("../dist/lib.js");

const { privateKey, publicKey } = await generateSigningKey();
const { privateKey: credential } = await generateSigningKey();
const device = CicadaClient("https://cicada.example", {
  type: "device",
  params: { privateKey },
});

/** Core's answer to a request signed with the Ed25519 key of an enrolled key. */
const REFUSED = {
  error:
    "A post-quantum signature is required: this key is registered with its post-quantum key (or signed with it before), a request signed with the Ed25519 key alone is no longer taken. Sign with a client which makes both signatures",
  trace: ["cause"],
};

afterEach(restoreFetch);

describe("a device client without ML-DSA-65", () => {
  it("tells what to do when Core refuses the onboarding or recovery key", async () => {
    assert.equal(await postQuantumSignaturesSupported(), false);
    for (const [call, says] of [
      [
        () => device.onboard({ name: "web-1", onboardingKey: credential }),
        /onboardingToken/,
      ],
      [() => device.recover({ recoveryKey: credential }), /on its page/],
    ]) {
      mockFetch(() => Response.json(REFUSED, { status: 401 }));
      const e = await rejection(call());
      assert.equal(e.status, 401);
      assert.equal(e.result.error, REFUSED.error);
      // First what works here, then why this client signed so
      // (mogh_auth_client), then what Core says.
      const [instead, why, ...trace] = e.result.trace;
      assert.match(instead, says);
      assert.match(why, /signed with the Ed25519 key alone/);
      assert.deepEqual(trace, REFUSED.trace);
      assert.equal(sent[0].init.headers["x-api-pq-public-key"], undefined);
    }
  });

  it("passes every other refusal on as it is", async () => {
    const result = { error: "Invalid client credentials", trace: ["cause"] };
    mockFetch(() => Response.json(result, { status: 401 }));
    for (const call of [
      () => device.onboard({ name: "web-1", onboardingKey: credential }),
      () => device.recover({ recoveryKey: credential }),
    ]) {
      assert.deepEqual((await rejection(call())).result, result);
    }
  });

  it("onboards with a platform token, its key not enrolled", async () => {
    mockFetch(() => Response.json({ id: "dev_1" }));
    await device.onboard({ name: "web-1", onboardingToken: "eyJ.token" });
    assert.deepEqual(JSON.parse(sent[0].init.body).public_keys, [publicKey]);
  });
});
