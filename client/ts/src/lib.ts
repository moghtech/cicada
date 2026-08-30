import { MoghAuthClient } from "mogh_auth_client";
import { ReadResponses, WriteResponses } from "./responses";
import {
  CreateApiToken,
  CreateApiTokenResponse,
  GetApiTokenInfoResponse,
  ReadRequest,
  RenewApiToken,
  RenewApiTokenResponse,
  UserEntity,
  WriteRequest,
} from "./types";

export * as MoghAuth from "mogh_auth_client";
export * as Types from "./types.js";
export type { ReadResponses, WriteResponses } from "./responses";

export type InitOptions =
  | { type: "jwt"; params: { jwt: string } }
  | { type: "api-key"; params: { key: string; secret: string } };

export type ClientState = {
  jwt: string | undefined;
  key: string | undefined;
  secret: string | undefined;
};

export function CicadaClient(url: string, options: InitOptions) {
  const state: ClientState = {
    jwt: options.type === "jwt" ? options.params.jwt : undefined,
    key: options.type === "api-key" ? options.params.key : undefined,
    secret: options.type === "api-key" ? options.params.secret : undefined,
  };

  const auth = MoghAuthClient(url + "/auth", state.jwt);

  const request = <Params, Res>(
    path: "/user" | "/read" | "/write",
    type: string,
    params: Params,
    method = "POST",
  ): Promise<Res> =>
    new Promise(async (res, rej) => {
      try {
        let response = await fetch(`${url}${path}${type ? "/" + type : ""}`, {
          method,
          body: JSON.stringify(params),
          headers: {
            ...(state.jwt
              ? {
                  authorization: state.jwt,
                }
              : state.key && state.secret
                ? {
                    "x-api-key": state.key,
                    "x-api-secret": state.secret,
                  }
                : {}),
            "content-type": "application/json",
          },
          credentials: "include",
        });
        if (response.status === 200) {
          const body: Res = await response.json();
          res(body);
        } else {
          try {
            const result = await response.json();
            rej({ status: response.status, result });
          } catch (error) {
            rej({
              status: response.status,
              result: {
                error: "Failed to get response body",
                trace: [JSON.stringify(error)],
              },
              error,
            });
          }
        }
      } catch (error) {
        rej({
          status: 1,
          result: {
            error: "Request failed with error",
            trace: [JSON.stringify(error)],
          },
          error,
        });
      }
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
  const tokenRequest = async <Res>(
    path: string,
    token: string,
    body: unknown,
  ): Promise<Res> => {
    const response = await fetch(`${url}${path}`, {
      method: "POST",
      body: JSON.stringify(body),
      headers: {
        "x-api-token": token,
        "content-type": "application/json",
      },
    });
    if (response.status === 200) {
      return await response.json();
    }
    throw {
      status: response.status,
      result: await response.json().catch((error) => ({
        error: "Failed to get response body",
        trace: [JSON.stringify(error)],
      })),
    };
  };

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
     * https://docs.rs/cicada_client/latest/cicada_client/api/user/index.html
     */
    getUser,
    /**
     * Call the `/read` api.
     *
     * ```
     * const stack = await cicada.read("GetNode", {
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
