import assert from "node:assert/strict";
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

const { CicadaClient } = await import("../dist/lib.js");

afterEach(restoreFetch);

const URL = "https://cicada.example";
const jwtClient = CicadaClient(URL, { type: "jwt", params: { jwt: "jwt-1" } });
const keyClient = CicadaClient(URL, {
  type: "api-key",
  params: { key: "K-1", secret: "S-1" },
});

/**
 * Every way a request leaves the client: the `request` helper
 * (read / write / getUser) and the `tokenRequest` one (the api
 * token self-ops). They must normalize failures the same way.
 */
const CALLS = [
  ["read", () => jwtClient.read("GetVersion", {})],
  [
    "write",
    () => keyClient.write("UpdateSigningKey", { id: "k", enabled: false }),
  ],
  ["getUser", () => jwtClient.getUser()],
  ["tokenInfo", () => jwtClient.tokenInfo("T_token_T")],
  ["renewToken", () => jwtClient.renewToken("T_token_T", { ttl_seconds: 60 })],
  ["revokeToken", () => jwtClient.revokeToken("T_token_T")],
];

describe("request errors", () => {
  it("passes Core's own json error through", async () => {
    const result = { error: "Invalid client credentials", trace: ["cause"] };
    for (const [name, call] of CALLS) {
      mockFetch(() => Response.json(result, { status: 401 }));
      // `server`: Core's own error (its trace a list), which a UI
      // may take as Core's word on the credentials.
      assert.deepEqual(
        await rejection(call()),
        { status: 401, result, server: true },
        name,
      );
    }
  });

  it("keeps extra fields and only the string lines of Core's trace", async () => {
    for (const [trace, expected, server] of [
      [undefined, [], false],
      ["cause", [], false],
      [{ 0: "cause" }, [], false],
      [["a", 1, null, { b: 1 }, "b"], ["a", "b"], true],
    ]) {
      for (const [name, call] of CALLS) {
        mockFetch(() =>
          Response.json(
            { error: "Forbidden", trace, code: 7 },
            { status: 403 },
          ),
        );
        assert.deepEqual(
          await rejection(call()),
          {
            status: 403,
            result: { error: "Forbidden", trace: expected, code: 7 },
            ...(server ? { server: true } : {}),
          },
          `${name} ${JSON.stringify(trace)}`,
        );
      }
    }
  });

  it("reports a json error of another shape by its status", async () => {
    // Eg. a gateway / WAF in front of Core: its body must not be
    // taken for Core's `{ error: string, trace: string[] }`.
    for (const foreign of [
      { error: { code: 403, message: "Forbidden" } },
      { error: true, message: "Forbidden" },
      { message: "Forbidden" },
      ["Forbidden"],
      "Forbidden",
      403,
      null,
    ]) {
      for (const [name, call] of CALLS) {
        mockFetch(() =>
          Response.json(foreign, { status: 403, statusText: "Forbidden" }),
        );
        assert.deepEqual(
          await rejection(call()),
          {
            status: 403,
            result: {
              error: "Request failed with status 403 Forbidden",
              trace: [JSON.stringify(foreign)],
            },
          },
          `${name} ${JSON.stringify(foreign)}`,
        );
      }
    }
  });

  it("keeps the status and start of a non json error body", async () => {
    for (const [name, call] of CALLS) {
      mockFetch(
        () =>
          new Response("<html>\n  <h1>502 Bad Gateway</h1>\n</html>", {
            status: 502,
            statusText: "Bad Gateway",
          }),
      );
      assert.deepEqual(
        await rejection(call()),
        {
          status: 502,
          result: {
            error: "Request failed with status 502 Bad Gateway",
            trace: ["<html> <h1>502 Bad Gateway</h1> </html>"],
          },
        },
        name,
      );
    }
  });

  it("cuts a long error body", async () => {
    mockFetch(() => new Response("x".repeat(600), { status: 500 }));
    const e = await rejection(jwtClient.read("GetVersion", {}));
    assert.deepEqual(e.result.trace, ["x".repeat(500) + "..."]);
  });

  it("handles an empty error body", async () => {
    for (const [name, call] of CALLS) {
      mockFetch(() => new Response(null, { status: 404 }));
      assert.deepEqual(
        await rejection(call()),
        {
          status: 404,
          result: { error: "Request failed with status 404", trace: [] },
        },
        name,
      );
    }
  });

  it("refuses a 200 whose body isn't json", async () => {
    // Eg. an SSO proxy's login page, or the url of the ui
    // serving index.html.
    for (const [name, call] of CALLS) {
      mockFetch(() => new Response("<!doctype html>\n<html>", { status: 200 }));
      const e = await rejection(call());
      assert.equal(e.status, 200, name);
      assert.equal(e.result.error, "Invalid response body", name);
      assert.equal(e.result.trace.length, 2, name);
      assert.match(e.result.trace[0], /^SyntaxError: /, name);
      assert.equal(e.result.trace[1], "<!doctype html> <html>", name);
      assert.ok(e.error instanceof SyntaxError, name);
    }
  });

  it("describes a network failure with its causes", async () => {
    for (const [name, call] of CALLS) {
      const failure = new TypeError("fetch failed", {
        cause: new Error("connect ECONNREFUSED 127.0.0.1:443"),
      });
      mockFetch(() => {
        throw failure;
      });
      const e = await rejection(call());
      assert.equal(e.status, 1, name);
      assert.deepEqual(
        e.result,
        {
          error: "Request failed with error",
          trace: [
            "TypeError: fetch failed",
            "Error: connect ECONNREFUSED 127.0.0.1:443",
          ],
        },
        name,
      );
      assert.equal(e.error, failure, name);
    }
  });

  it("describes a thrown value which isn't an Error", async () => {
    mockFetch(() => {
      throw "offline";
    });
    const e = await rejection(jwtClient.read("GetVersion", {}));
    assert.deepEqual(e.result, {
      error: "Request failed with error",
      trace: ["offline"],
    });
  });

  it("reports a body which fails to read", async () => {
    for (const [name, call] of CALLS) {
      const failure = new Error("connection reset");
      mockFetch(
        () =>
          new Response(
            new ReadableStream({
              start(controller) {
                controller.error(failure);
              },
            }),
            { status: 200 },
          ),
      );
      const e = await rejection(call());
      assert.equal(e.status, 200, name);
      assert.equal(e.result.error, "Failed to get response body", name);
      assert.deepEqual(e.result.trace, ["Error: connection reset"], name);
    }
  });
});

describe("responses", () => {
  it("resolves the json body", async () => {
    for (const [name, call] of CALLS) {
      const body = { version: "1.0.0" };
      mockFetch(() => Response.json(body));
      const expected = name === "revokeToken" ? undefined : body;
      assert.deepEqual(await call(), expected, name);
    }
  });
});

describe("request shape", () => {
  it("sends read / write with the jwt", async () => {
    mockFetch(() => Response.json({}));
    await jwtClient.read("ListSigningKeys", { limit: 10 });
    assert.equal(sent.length, 1);
    const [{ url, init }] = sent;
    assert.equal(url, `${URL}/read/ListSigningKeys`);
    assert.equal(init.method, "POST");
    assert.equal(init.body, JSON.stringify({ limit: 10 }));
    assert.deepEqual(init.headers, {
      authorization: "jwt-1",
      "content-type": "application/json",
    });
    assert.equal(init.credentials, "include");
  });

  it("sends read / write with the api key", async () => {
    mockFetch(() => Response.json([]));
    await keyClient.write("BatchDeleteSigningKeys", { ids: ["k"] });
    const [{ url, init }] = sent;
    assert.equal(url, `${URL}/write/BatchDeleteSigningKeys`);
    assert.equal(init.method, "POST");
    assert.equal(init.body, JSON.stringify({ ids: ["k"] }));
    assert.deepEqual(init.headers, {
      "x-api-key": "K-1",
      "x-api-secret": "S-1",
      "content-type": "application/json",
    });
    assert.equal(init.credentials, "include");
  });

  it("gets the user without a body", async () => {
    mockFetch(() => Response.json({}));
    await jwtClient.getUser();
    const [{ url, init }] = sent;
    assert.equal(url, `${URL}/user`);
    assert.equal(init.method, "GET");
    assert.equal(init.body, undefined);
  });

  it("sends the token self-ops with the token they act on", async () => {
    for (const [call, path, body] of [
      [() => keyClient.tokenInfo("T_token_T"), "/read/GetApiTokenInfo", {}],
      [
        () => keyClient.renewToken("T_token_T", { ttl_seconds: 60 }),
        "/write/RenewApiToken",
        { ttl_seconds: 60 },
      ],
      [() => keyClient.renewToken("T_token_T"), "/write/RenewApiToken", {}],
      [() => keyClient.revokeToken("T_token_T"), "/write/RevokeApiToken", {}],
    ]) {
      mockFetch(() => Response.json({}));
      await call();
      const [{ url, init }] = sent;
      assert.equal(url, `${URL}${path}`);
      assert.equal(init.method, "POST");
      assert.equal(init.body, JSON.stringify(body));
      // Not the client's own credentials, and no cookies.
      assert.deepEqual(init.headers, {
        "x-api-token": "T_token_T",
        "content-type": "application/json",
      });
      assert.equal(init.credentials, undefined);
    }
  });

  it("follows no redirect, whatever the credential", async () => {
    // Outside a browser, `fetch` sends every header but
    // `Authorization` on to wherever a redirect points, and a 307 /
    // 308 sends the body again with any credential.
    for (const [call, redirect] of [
      [() => keyClient.read("GetVersion", {}), "error"],
      [() => keyClient.write("UpdateSigningKey", { id: "k" }), "error"],
      [() => jwtClient.tokenInfo("T_token_T"), "error"],
      [() => jwtClient.renewToken("T_token_T"), "error"],
      [() => jwtClient.revokeToken("T_token_T"), "error"],
      // A jwt rides `Authorization`, which isn't sent on: the body
      // would be.
      [() => jwtClient.read("GetVersion", {}), "error"],
    ]) {
      mockFetch(() => Response.json({}));
      await call();
      assert.equal(sent[0].init.redirect, redirect, call.toString());
    }
    mockFetch(() => {
      throw new TypeError("fetch failed", {
        cause: new Error("unexpected redirect"),
      });
    });
    const e = await rejection(keyClient.read("GetVersion", {}));
    assert.equal(e.status, 1);
  });

  it("calls the auth api with the client's credential", async () => {
    // An api key client too: Core takes it for the manage requests
    // open to api keys (GetUserId, the provider / issuer requests).
    for (const [client, headers] of [
      [keyClient, { "x-api-key": "K-1", "x-api-secret": "S-1" }],
      [jwtClient, { authorization: "jwt-1" }],
    ]) {
      mockFetch(() => Response.json({ user_id: "u" }));
      await client.auth.manage("GetUserId", {});
      const [{ url, init }] = sent;
      assert.equal(url, `${URL}/auth/manage/GetUserId`);
      assert.deepEqual(init.headers, {
        ...headers,
        "content-type": "application/json",
      });
    }
  });

  it("sends read / write like the auth api, by the same helper", async () => {
    const userClient = CicadaClient(URL, {
      type: "signing-key",
      params: {
        privateKey:
          "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC",
      },
    });
    // The parts the credential decides: which headers carry it and the
    // cookie. (The auth api follows no redirect with any credential,
    // for the passwords and tokens in its bodies.)
    const shape = ({ init }) => ({
      headers: Object.keys(init.headers).sort(),
      credentials: init.credentials,
    });
    for (const client of [jwtClient, keyClient, userClient]) {
      mockFetch(() => Response.json({}));
      await client.read("GetVersion", {});
      const read = sent[0];
      mockFetch(() => Response.json({}));
      await client.auth.manage("GetUserId", {});
      assert.deepEqual(shape(read), shape(sent[0]));
      if (client !== jwtClient) assert.equal(read.init.redirect, "error");
    }
  });

  it("mints a token only with a key: an api key or a signing key", async () => {
    mockFetch(() => Response.json({ token: "T_new_T" }));
    const e = await rejection(jwtClient.createToken());
    assert.ok(e instanceof Error);
    assert.match(e.message, /api-key/);
    assert.equal(sent.length, 0);

    assert.deepEqual(await keyClient.createToken({ ttl_seconds: 60 }), {
      token: "T_new_T",
    });
    const [{ url, init }] = sent;
    assert.equal(url, `${URL}/write/CreateApiToken`);
    assert.equal(init.body, JSON.stringify({ ttl_seconds: 60 }));
    assert.equal(init.headers["x-api-key"], "K-1");
  });
});
