import { MoghAuthClient, type RequestError } from "mogh_auth_client";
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
 * A failed request, as the promises of `CicadaClient` reject: the
 * same shape as the auth client's (`MoghAuth.RequestError`).
 *
 * - `status`: the http status, `1` when Core wasn't reached
 *   (network / CORS failure).
 * - `result`: `{ error, trace }`, `error` always a string and
 *   `trace` only strings. A body of another shape (a proxy's error
 *   page, a gateway's `{ "error": { "code": 403 } }`) is reported
 *   as the status, with the start of the body as the trace.
 * - A 200 whose body isn't json (eg. an SSO proxy's login page)
 *   rejects too, with `error: "Invalid response body"`.
 */
export type { RequestError };

type Body =
  /** Reading the body failed. */
  | { read: false; error: unknown }
  | { read: true; text: string; parsed: true; json: unknown }
  | { read: true; text: string; parsed: false; parseError: unknown };

/** The response body, parsed when it is json. */
async function readBody(response: Response): Promise<Body> {
  let text: string;
  try {
    text = await response.text();
  } catch (error) {
    return { read: false, error };
  }
  try {
    return { read: true, text, parsed: true, json: JSON.parse(text) };
  } catch (parseError) {
    return { read: true, text, parsed: false, parseError };
  }
}

/**
 * A readable message for a caught error and its causes.
 * `JSON.stringify` gives `{}` for an `Error`.
 */
function describeError(error: unknown): string[] {
  const messages: string[] = [];
  let current = error;
  for (let depth = 0; depth < 5 && current != null; depth++) {
    if (current instanceof Error) {
      messages.push([current.name, current.message].filter(Boolean).join(": "));
      current = current.cause;
    } else {
      messages.push(String(current));
      break;
    }
  }
  const filtered = messages.filter(Boolean);
  return filtered.length ? filtered : ["Unknown error"];
}

/**
 * The parsed error body when it has the shape of Core's errors: an
 * object whose `error` is a string. Other json (the error of a proxy
 * / gateway) is not passed on as is, it would break the declared
 * shape of `RequestError.result`.
 */
function errorBody(
  body: Body,
): (Record<string, unknown> & { error: string }) | undefined {
  if (!body.read || !body.parsed) return undefined;
  const { json } = body;
  if (!json || typeof json !== "object" || Array.isArray(json)) {
    return undefined;
  }
  const { error } = json as { error?: unknown };
  return typeof error === "string"
    ? (json as Record<string, unknown> & { error: string })
    : undefined;
}

/** The strings of `trace`, when it is a list. */
function traceList(trace: unknown): string[] {
  return Array.isArray(trace)
    ? trace.filter((line): line is string => typeof line === "string")
    : [];
}

/** The start of a response body which isn't the expected json. */
function bodySnippet(text: string): string[] {
  const snippet = text.replace(/\s+/g, " ").trim();
  if (!snippet) return [];
  return [snippet.length > 500 ? snippet.slice(0, 500) + "..." : snippet];
}

function statusMessage({ status, statusText }: Response) {
  return `Request failed with status ${status} ${statusText}`.trim();
}

/**
 * Send a request and read its json response, rejecting with a
 * normalized `RequestError` on any failure.
 */
async function sendRequest<Res>(
  input: string,
  init: RequestInit,
): Promise<Res> {
  let response: Response;
  try {
    response = await fetch(input, init);
  } catch (error) {
    throw {
      status: 1,
      result: {
        error: "Request failed with error",
        trace: describeError(error),
      },
      error,
    } satisfies RequestError;
  }
  const body = await readBody(response);
  if (!body.read) {
    throw {
      status: response.status,
      result: {
        error: "Failed to get response body",
        trace: describeError(body.error),
      },
      error: body.error,
    } satisfies RequestError;
  }
  if (response.status === 200) {
    if (body.parsed) return body.json as Res;
    throw {
      status: response.status,
      result: {
        error: "Invalid response body",
        trace: [...describeError(body.parseError), ...bodySnippet(body.text)],
      },
      error: body.parseError,
    } satisfies RequestError;
  }
  const error = errorBody(body);
  if (error) {
    throw {
      status: response.status,
      result: { ...error, trace: traceList(error.trace) },
    } satisfies RequestError;
  }
  // Not an error of Core, eg. a proxy's 502 page,
  // or its json error of another shape.
  throw {
    status: response.status,
    result: {
      error: statusMessage(response),
      trace: bodySnippet(body.text),
    },
  } satisfies RequestError;
}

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
    sendRequest<Res>(`${url}${path}${type ? "/" + type : ""}`, {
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
    sendRequest<Res>(`${url}${path}`, {
      method: "POST",
      body: JSON.stringify(body),
      headers: {
        "x-api-token": token,
        "content-type": "application/json",
      },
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
