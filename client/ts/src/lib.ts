import {
  MoghAuthClient,
  credentialHeaders,
  fetchJson,
  type RequestError,
} from "mogh_auth_client";
import { ReadResponses, WriteResponses } from "./responses.js";
import {
  CreateApiToken,
  CreateApiTokenResponse,
  GetApiTokenInfoResponse,
  ReadRequest,
  RenewApiToken,
  RenewApiTokenResponse,
  UserEntity,
  WriteRequest,
} from "./types.js";

export * as MoghAuth from "mogh_auth_client";
export * as Types from "./types.js";
export type { ReadResponses, WriteResponses } from "./responses.js";

/**
 * The credentials of `CicadaClient`. Signing keys (signed requests
 * carry `X-API-PUBLIC-KEY`, `X-API-HOST`, `X-API-TIMESTAMP`,
 * `X-API-NONCE` and `X-API-SIGNATURE`) aren't supported here: create and manage
 * them with `auth.manage("CreateSigningKey")` / `read("ListSigningKeys")`,
 * and sign with the Rust `cicada_client` or the Terraform provider.
 */
export type InitOptions =
  | { type: "jwt"; params: { jwt: string } }
  | { type: "api-key"; params: { key: string; secret: string } };

export type ClientState = {
  jwt: string | undefined;
  key: string | undefined;
  secret: string | undefined;
};

/**
 * A failed request, as the promises of `CicadaClient` reject:
 * `MoghAuth.RequestError`, as the auth client's (`auth`) reject too.
 * Every request is sent with `MoghAuth.fetchJson`.
 *
 * - `status`: the http status, `1` when Core wasn't reached
 *   (network / CORS failure), or answered a request carrying an api
 *   key or token with a redirect, which isn't followed.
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
  const state: ClientState = {
    jwt: options.type === "jwt" ? options.params.jwt : undefined,
    key: options.type === "api-key" ? options.params.key : undefined,
    secret: options.type === "api-key" ? options.params.secret : undefined,
  };

  // The client's own credential, an api key included: the requests
  // of `auth.manage` open to api keys work with an api key client.
  const auth = MoghAuthClient(url + "/auth", state);

  const request = <Params, Res>(
    path: "/user" | "/read" | "/write",
    type: string,
    params: Params,
    method = "POST",
  ): Promise<Res> =>
    // A request carrying an api key doesn't follow redirects (see
    // `MoghAuth.fetchResponse`).
    fetchJson<Res>(`${url}${path}${type ? "/" + type : ""}`, {
      method,
      body: JSON.stringify(params),
      headers: {
        ...credentialHeaders(state),
        "content-type": "application/json",
      },
      credentials: "include",
    });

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
  };
}
