import {
  MoghAuthClient,
  POST_QUANTUM_SIGNATURE_REQUIRED,
  fetchJson,
  fetchJsonWithCredential,
  fetchSignedJson,
  hybridPublicKey,
  requestFailed,
  requestSigner,
  signingKeys,
  type ClientCredential,
  type RequestError,
  type RequestSigner,
  type SigningKeys,
} from "mogh_auth_client";
import { ReadResponses, WriteResponses } from "./responses.js";
import {
  CreateApiToken,
  CreateApiTokenResponse,
  CreateDevice,
  DeviceRecord,
  GetApiTokenInfoResponse,
  ReadRequest,
  RecoverDevice,
  RenewApiToken,
  RenewApiTokenResponse,
  UserEntity,
  WriteRequest,
} from "./types.js";

export * as MoghAuth from "mogh_auth_client";
export * as Types from "./types.js";
export type { ReadResponses, WriteResponses } from "./responses.js";
export {
  generateSigningKey,
  hybridPublicKey,
  postQuantumSignaturesSupported,
  signingKeys,
} from "mogh_auth_client";
export type { SigningKeys } from "mogh_auth_client";

/**
 * What a signed request is signed as, named in `X-API-TYPE`: which
 * table Core looks the verified signer up in.
 */
export type ClientType = "User" | "Device" | "OnboardingKey" | "RecoveryKey";

/**
 * The credentials of `CicadaClient`:
 * - `jwt`: a session token, sent as `Authorization`.
 * - `api-key`: an api key pair, sent as `X-API-KEY` / `X-API-SECRET`.
 * - `signing-key`: the private key of one of the user's signing keys,
 *   an Ed25519 key as pkcs8 (pem, or base64 der: the `private_key`
 *   `CreateSigningKey` returns, or one of a pair generated elsewhere
 *   whose public key was given to it). Every request is signed with it
 *   (`X-API-TYPE: User`), the key itself is never sent. `auth.manage`
 *   is signed too: Core lets a signing key do what an api key may
 *   there, not the account requests.
 * - `device`: a device's private key (the same forms, or exactly 32
 *   raw bytes). Every request is signed as the device (`X-API-TYPE:
 *   Device`). `onboard` registers a device Core doesn't know yet, and
 *   `recover` restores one whose key Core refuses.
 *
 * The signed clients sign with WebCrypto (`crypto.subtle`), so they
 * need a runtime whose WebCrypto has Ed25519: node 22 or later, Deno,
 * Bun, and current browsers. Where it has ML-DSA-65 too
 * (`postQuantumSignaturesSupported`: eg. node 24.7 or later built
 * with OpenSSL 3.5 or later, Deno 2.9, Chromium 159), every request
 * is signed with both keys of the private key, the Ed25519 key and
 * the post-quantum (ML-DSA-65) key derived from it: six headers,
 * about 7 KB. Elsewhere with the Ed25519 key alone, which Core
 * refuses (`401`, "A post-quantum signature is required", with why
 * this client signed so as the first line of the `trace`) for a key
 * which is enrolled: registered with the fingerprint of its
 * post-quantum key, or by its first request signed with both keys
 * (Core's `signed_request_post_quantum_signatures`). Their requests
 * follow no redirect and carry no cookies. A key which doesn't parse
 * rejects every request (`status: 1`, the reason as the `trace`,
 * never the key).
 *
 * `onboard` with an `onboardingKey`, and `recover`, need a runtime
 * with ML-DSA-65 (`postQuantumSignaturesSupported`; node 22 is not
 * enough): Core makes each onboarding key and each recovery key
 * enrolled, so it refuses their requests signed with the Ed25519 key
 * alone, unless its `signed_request_post_quantum_signatures` is
 * `optional`.
 */
export type InitOptions =
  | { type: "jwt"; params: { jwt: string } }
  | { type: "api-key"; params: { key: string; secret: string } }
  | { type: "signing-key"; params: { privateKey: string } }
  | { type: "device"; params: { privateKey: string } };

export type ClientState = {
  jwt: string | undefined;
  key: string | undefined;
  secret: string | undefined;
  /**
   * The key pair of a `signing-key` or `device` client, parsed once
   * (a key which doesn't parse rejects every request).
   */
  keys: Promise<SigningKeys> | undefined;
  /** What a signed client signs as. */
  clientType: ClientType | undefined;
};

/** How a `device` client registers itself on Core (`onboard`). */
export type OnboardOptions = {
  /** The device name to onboard as. */
  name: string;
  /**
   * The onboarding key (its private key, as the `private_key` of
   * `CreateOnboardingKey`) signing the registration. One of
   * `onboardingKey` and `onboardingToken`. Needs a runtime with
   * ML-DSA-65 (see `onboard`).
   */
  onboardingKey?: string;
  /**
   * A platform token to register with instead: the pod's service
   * account token (Kubernetes), a CI job's, accepted by a trusted
   * issuer rule an onboarding key is bound to on Core. Presented as
   * `Authorization: Bearer`.
   */
  onboardingToken?: string;
  /**
   * The source ip whitelist to onboard with (CIDR ranges / bare ips).
   * Empty inherits the onboarding key's.
   */
  cidrWhitelist?: string[];
};

/** How a `device` client restores its access on Core (`recover`). */
export type RecoverOptions = {
  /**
   * The single-use recovery key created for the device (the
   * `private_key` of `CreateRecoveryKey`), signing the recovery.
   */
  recoveryKey: string;
  /**
   * The device's new public key, its only key from here on (base64
   * spki der, or pem), optionally followed by the fingerprint of its
   * post-quantum key (`<public key>.<fingerprint>`, which registers it
   * enrolled). Default: this client's, with its fingerprint where the
   * runtime has ML-DSA-65, so a client built with the new key recovers
   * and then authenticates with it. A runtime without ML-DSA-65
   * recovers only where Core's `signed_request_post_quantum_signatures`
   * is `optional` (see `recover`). Persist the new private key before
   * recovering: Core consumes the recovery key as it switches.
   */
  publicKey?: string;
};

/**
 * A failed request, as the promises of `CicadaClient` reject:
 * `MoghAuth.RequestError`, as the auth client's (`auth`) reject too.
 * Every request is sent by a `MoghAuth` fetch helper: read / write
 * with `fetchJsonWithCredential`, like the auth client's.
 *
 * - `status`: the http status, `1` when Core wasn't reached
 *   (network / CORS failure), or answered a request carrying a
 *   credential (a jwt, an api key, a token or a signature) with a
 *   redirect, which isn't followed.
 *   Also a signed request which wasn't sent: its key doesn't parse,
 *   or it carries other credentials.
 * - `result`: `{ error, trace }`, `error` always a string and
 *   `trace` only strings. A body of another shape (a proxy's error
 *   page, a gateway's `{ "error": { "code": 403 } }`) is reported
 *   as the status, with the start of the body as the trace.
 * - `server`: set when `result` is Core's own error body.
 * - A 200 whose body isn't json (eg. an SSO proxy's login page)
 *   rejects too, with `error: "Invalid response body"`.
 */
export type { RequestError };

export function CicadaClient(url: string, options: InitOptions) {
  // Requests go to `${url}/read/...`: a trailing slash would double.
  url = url.replace(/\/+$/, "");

  const signed = options.type === "signing-key" || options.type === "device";
  const clientType: ClientType | undefined =
    options.type === "signing-key"
      ? "User"
      : options.type === "device"
        ? "Device"
        : undefined;
  const state: ClientState = {
    jwt: options.type === "jwt" ? options.params.jwt : undefined,
    key: options.type === "api-key" ? options.params.key : undefined,
    secret: options.type === "api-key" ? options.params.secret : undefined,
    keys: signed
      ? parsedKeys(options.params.privateKey, options.type === "device")
      : undefined,
    clientType,
  };

  /**
   * A signer for `keys` as `type`: every request signed for the host
   * of `url` and the path after it (the one Core receives, where a
   * reverse proxy strips a prefix of the address), with the client
   * type sent along.
   */
  const signerAs = (
    keys: Promise<SigningKeys>,
    type: ClientType,
  ): RequestSigner =>
    requestSigner(keys, { address: url, headers: { "x-api-type": type } });

  const signer =
    state.keys && clientType ? signerAs(state.keys, clientType) : undefined;

  /**
   * What the client's requests are sent with: the signer of a signed
   * client, otherwise the jwt or the api key of `state`.
   */
  const credential: ClientCredential = signer ? { sign: signer } : state;

  // The client's own credential, an api key included: the requests
  // of `auth.manage` open to api keys work with an api key client,
  // and a signed client signs them.
  const auth = MoghAuthClient(url + "/auth", credential);

  // Sent like the auth client's requests, by the helper holding the
  // policy for every client (`fetchJsonWithCredential`): signed
  // without cookies or redirects, or with the jwt / api key headers
  // and the session cookie, following no redirect either.
  const request = async <Params, Res>(
    path: "/user" | "/read" | "/write",
    type: string,
    params: Params,
    method = "POST",
  ): Promise<Res> =>
    await fetchJsonWithCredential<Res>(
      `${url}${path}${type ? "/" + type : ""}`,
      {
        method,
        body: JSON.stringify(params),
        headers: { "content-type": "application/json" },
      },
      credential,
    );

  const getUser = async () =>
    await request<undefined, UserEntity>("/user", "", undefined, "GET");

  const read = async <
    T extends ReadRequest["type"],
    Req extends Extract<ReadRequest, { type: T }>,
  >(
    type: T,
    params: Req["params"],
  ) =>
    await request<Req["params"], ReadResponses[Req["type"]]>(
      "/read",
      type,
      params,
    );

  const write = async <
    T extends WriteRequest["type"],
    Req extends Extract<WriteRequest, { type: T }>,
  >(
    type: T,
    params: Req["params"],
  ) =>
    await request<Req["params"], WriteResponses[Req["type"]]>(
      "/write",
      type,
      params,
    );

  // The token requests ride the standard read / write dispatch,
  // but the self-ops authenticate with the token they act on
  // rather than the client's stored credentials.
  const tokenRequest = <Res>(
    path: string,
    token: string,
    body: unknown,
  ): Promise<Res> =>
    fetchJson<Res>(`${url}${path}`, {
      method: "POST",
      body: JSON.stringify(body),
      headers: {
        "x-api-token": token,
        "content-type": "application/json",
      },
      // Not followed: `fetch` outside a browser sends the token on
      // to wherever a redirect points (an SSO proxy's login page, a
      // moved server). `fetchJson` only knows the api key headers.
      redirect: "error",
    });

  /**
   * Mint a short lived api token (`/write/CreateApiToken`) from the
   * client's api key credentials. Requires `api-key` init options —
   * the server only mints for key-authenticated requests.
   */
  const createToken = async (body?: CreateApiToken) => {
    if (!state.key || !state.secret) {
      throw new Error(
        "createToken requires api-key credentials (InitOptions type 'api-key')",
      );
    }
    return await write("CreateApiToken", body ?? {});
  };

  /** The presented token's expiry (`/read/GetApiTokenInfo`). */
  const tokenInfo = async (token: string) =>
    await tokenRequest<GetApiTokenInfoResponse>(
      "/read/GetApiTokenInfo",
      token,
      {},
    );

  /**
   * Extend the presented token (`/write/RenewApiToken`), never past
   * its max_expires.
   */
  const renewToken = async (token: string, body?: RenewApiToken) =>
    await tokenRequest<RenewApiTokenResponse>(
      "/write/RenewApiToken",
      token,
      body ?? {},
    );

  /** Revoke the presented token immediately (`/write/RevokeApiToken`). */
  const revokeToken = async (token: string) => {
    await tokenRequest<unknown>("/write/RevokeApiToken", token, {});
  };

  /** The keys of a signed client, or why there are none. */
  const ownKeys = async (): Promise<SigningKeys> => {
    if (!state.keys) {
      throw new Error(
        "A signing-key or device client is needed (InitOptions type 'signing-key' or 'device')",
      );
    }
    return await state.keys;
  };

  /**
   * The public key of a `signing-key` or `device` client, base64 spki
   * der: what Core stores for it, and lists as its `public_key`.
   * Rejects with the reason the private key doesn't parse, and for a
   * `jwt` or `api-key` client.
   */
  const publicKey = async () => (await ownKeys()).publicKey;

  /**
   * The public key of a `signing-key` or `device` client followed by
   * the fingerprint of its post-quantum key: `<public key>.<fingerprint>`
   * (105 characters), the form to register the key with enrolled
   * from the start (`CreateSigningKey`, a device's `public_keys`,
   * `AddDevicePublicKey`, `RecoverDevice`): Core then takes its
   * requests signed with both keys only. Only the holder of the
   * private key can tell the fingerprint. Rejects where the runtime
   * has no ML-DSA-65 (register `publicKey()` there: the key is
   * enrolled by its first request signed with both), and like
   * `publicKey`.
   */
  const ownHybridPublicKey = async () => hybridPublicKey(await ownKeys());

  /**
   * A signed `POST` of `body` to `path`, by `sign`: an onboarding or a
   * recovery key, which Core makes enrolled for post-quantum signatures.
   * So Core refuses it in a runtime without ML-DSA-65 (unless its
   * `signed_request_post_quantum_signatures` is `optional`), and the
   * trace then starts with `instead`, what works there.
   */
  const signedWrite = async <Res>(
    path: string,
    body: unknown,
    sign: RequestSigner,
    instead: string,
  ): Promise<Res> => {
    try {
      return await fetchSignedJson<Res>(
        `${url}${path}`,
        {
          method: "POST",
          body: JSON.stringify(body),
          headers: { "content-type": "application/json" },
        },
        sign,
      );
    } catch (e) {
      const error = e as RequestError;
      if (error.result.error.startsWith(POST_QUANTUM_SIGNATURE_REQUIRED)) {
        error.result.trace = [instead, ...(error.result.trace ?? [])];
      }
      throw error;
    }
  };

  /**
   * Register this device on Core (`/write/CreateDevice`), with its own
   * public key (with the fingerprint of its post-quantum key where the
   * runtime has ML-DSA-65: enrolled from the start, as this client
   * signs with both keys there), by the onboarding key or platform
   * token of `options`:
   * a `device` client whose key Core doesn't know yet (`401`). Core
   * applies the onboarding key's groups, key max age and ephemeral
   * window. A `409` says a device of the name exists already: this
   * one, onboarded concurrently (the key then authenticates), or
   * another, under another key.
   *
   * With an onboarding key the runtime must have ML-DSA-65, unless
   * Core's `signed_request_post_quantum_signatures` is `optional`: Core
   * makes each onboarding key enrolled, and refuses its requests signed
   * with the Ed25519 key alone (`401`, the `trace` then starts with
   * what works in this runtime).
   */
  const onboard = async (options: OnboardOptions): Promise<DeviceRecord> => {
    if (clientType !== "Device") {
      throw new Error(
        "onboard requires a device client (InitOptions type 'device')",
      );
    }
    const onboardingKey = options.onboardingKey?.trim();
    const onboardingToken = options.onboardingToken?.trim();
    if (!onboardingKey && !onboardingToken) {
      throw new Error(
        "onboard requires an onboardingKey or an onboardingToken",
      );
    }
    let own: SigningKeys;
    try {
      own = await ownKeys();
    } catch (error) {
      throw requestFailed(error);
    }
    const body: CreateDevice = {
      name: options.name,
      enabled: true,
      public_keys: [registered(own)],
      // Empty inherits the onboarding key's whitelist on Core.
      cidr_whitelist: options.cidrWhitelist ?? [],
    };
    if (onboardingKey) {
      // Signed with the onboarding key, as that key.
      return await signedWrite<DeviceRecord>(
        "/write/CreateDevice",
        body,
        signerAs(parsedKeys(onboardingKey, false), "OnboardingKey"),
        'This runtime has no ML-DSA-65, which an onboarding key needs. Unless Core\'s signed_request_post_quantum_signatures is "required", onboard with a platform token here (onboardingToken), or add the public key of this device (publicKey()) to Cicada by hand',
      );
    }
    // A bearer request typed as the onboarding key the token stands
    // for, which Core verifies through its trusted issuers.
    return await fetchJson<DeviceRecord>(`${url}/write/CreateDevice`, {
      method: "POST",
      body: JSON.stringify(body),
      headers: {
        authorization: `Bearer ${onboardingToken}`,
        "x-api-type": "OnboardingKey",
        "content-type": "application/json",
      },
      // The token would be sent on to wherever a redirect points.
      redirect: "error",
    });
  };

  /**
   * Restore this device's access (`/write/RecoverDevice`) with a
   * single-use recovery key, when Core refuses the device's key
   * (expired, lost or replaced, or the device was created without
   * one): Core makes the new public key (by default this client's,
   * with the fingerprint of its post-quantum key where the runtime
   * has ML-DSA-65) the device's only key and consumes the recovery
   * key, in one transaction. The sessions of the replaced keys are
   * closed. A disabled device is refused (`403`) without consuming
   * the key.
   *
   * The runtime must have ML-DSA-65, unless Core's
   * `signed_request_post_quantum_signatures` is `optional`: Core makes
   * each recovery key enrolled, and refuses its requests signed with
   * the Ed25519 key alone (`401`, the `trace` then starts with what
   * works in this runtime).
   */
  const recover = async (options: RecoverOptions): Promise<DeviceRecord> => {
    if (clientType !== "Device") {
      throw new Error(
        "recover requires a device client (InitOptions type 'device')",
      );
    }
    let public_key = options.publicKey?.trim();
    if (!public_key) {
      try {
        public_key = registered(await ownKeys());
      } catch (error) {
        throw requestFailed(error);
      }
    }
    const body: RecoverDevice = { public_key };
    return await signedWrite<DeviceRecord>(
      "/write/RecoverDevice",
      body,
      signerAs(parsedKeys(options.recoveryKey, false), "RecoveryKey"),
      'This runtime has no ML-DSA-65, which a recovery key needs. Unless Core\'s signed_request_post_quantum_signatures is "required", add the public key of this device (publicKey()) by hand, on its page in Cicada',
    );
  };

  return {
    /**
     * Call the `/auth` api.
     *
     * ```
     * const { jwt } = await cicada.auth.login("LoginLocalUser", {
     *   username: "test-user",
     *   password: "test-pass"
     * });
     * ```
     *
     * https://docs.rs/mogh_auth_client/latest/mogh_auth_client/api/index.html
     */
    auth,
    /**
     * Get the current (calling) user.
     *
     * ```
     * const user = await cicada.getUser();
     * ```
     *
     * https://docs.rs/cicada_client/latest/cicada_client/entities/user/struct.UserEntity.html
     */
    getUser,
    /**
     * Call the `/read` api.
     *
     * ```
     * const node = await cicada.read("GetNode", {
     *   id: "asdfasdfasdf"
     * });
     * ```
     *
     * https://docs.rs/cicada_client/latest/cicada_client/api/read/index.html
     */
    read,
    /**
     * Call the `/write` api.
     *
     * ```
     * const node = await cicada.write("UpdateNode", {
     *   id: "asdfasdfdsa",
     *   parent: 3,
     * });
     * ```
     *
     * https://docs.rs/cicada_client/latest/cicada_client/api/write/index.html
     */
    write,
    /**
     * Mint a short lived api token from the client's api key
     * credentials, presented as `X-API-TOKEN` afterwards.
     *
     * ```
     * const { token, expires } = await cicada.createToken({ ttl_seconds: 3600 });
     * ```
     */
    createToken,
    /** The presented token's expiry. */
    tokenInfo,
    /** Extend the presented token, never past its max_expires. */
    renewToken,
    /** Revoke the presented token immediately. */
    revokeToken,
    /**
     * The public key of a `signing-key` or `device` client, base64
     * spki der.
     *
     * ```
     * const device = CicadaClient(url, { type: "device", params: { privateKey } });
     * console.log(await device.publicKey());
     * ```
     */
    publicKey,
    /**
     * The public key of a `signing-key` or `device` client with the
     * fingerprint of its post-quantum key, `<public key>.<fingerprint>`:
     * what to register it with, enrolled from the start. Rejects where
     * the runtime has no ML-DSA-65.
     *
     * ```
     * console.log(await device.hybridPublicKey());
     * ```
     */
    hybridPublicKey: ownHybridPublicKey,
    /**
     * Register a `device` client's device on Core, with an onboarding
     * key or a platform token. An onboarding key needs a runtime with
     * ML-DSA-65, unless Core's `signed_request_post_quantum_signatures`
     * is `optional`.
     *
     * ```
     * await device.onboard({ name: "web-1", onboardingKey });
     * ```
     */
    onboard,
    /**
     * Restore a `device` client's access with a single-use recovery
     * key, making its key the device's only one. Needs a runtime with
     * ML-DSA-65, unless Core's `signed_request_post_quantum_signatures`
     * is `optional`.
     *
     * ```
     * await device.recover({ recoveryKey });
     * ```
     */
    recover,
  };
}

/**
 * The public key `keys` register with: followed by the fingerprint of
 * its post-quantum key where the runtime has ML-DSA-65 (the keys sign
 * with both there, and Core takes the key enrolled from the start),
 * the public key alone elsewhere (where they sign with the Ed25519 key
 * alone, which an enrolled key could no longer do).
 */
function registered(keys: SigningKeys): string {
  return keys.postQuantum ? hybridPublicKey(keys) : keys.publicKey;
}

/**
 * The key pair of `privateKey`, parsed once and awaited by the requests
 * signed with it: a key which doesn't parse rejects them, not the
 * process (the rejection is handled where it is awaited).
 */
function parsedKeys(privateKey: string, inline: boolean): Promise<SigningKeys> {
  const keys = signingKeys(privateKey, { inline });
  keys.catch(() => {});
  return keys;
}
