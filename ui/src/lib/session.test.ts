import { MoghAuth } from "cicada_client";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  FIRST_ANSWER_WAIT_MS,
  TRUSTED_FOR_MS,
  sendableJwt,
  sendWithJwt,
  subscribeRefusals,
} from "./session";

// The session is module state: every test uses its own tokens.

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

/** A request the test answers. */
function pending<T = string>() {
  let resolve!: (value: T) => void;
  let reject!: (e: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { send: vi.fn(() => promise), resolve, reject };
}

/** Core's own refusal, as the client rejects with it. */
function refusal(status: number) {
  return { status, result: { error: "Invalid", trace: [] }, server: true };
}

/** Lets the settled requests' continuations run. */
const settle = () => new Promise((resolve) => setTimeout(resolve, 0));

/** Makes Core take `jwt` (one answered request). */
async function take(jwt: string) {
  await sendWithJwt(jwt, async () => "ok");
}

describe("sendWithJwt", () => {
  it("sends one request of a burst first, the others once it's answered", async () => {
    const first = pending();
    const others = [pending(), pending()];
    const sent = [
      sendWithJwt("burst-a", first.send),
      ...others.map((other) => sendWithJwt("burst-a", other.send)),
    ];
    await settle();
    expect(first.send).toHaveBeenCalledTimes(1);
    for (const other of others) expect(other.send).not.toHaveBeenCalled();

    first.resolve("first");
    await settle();
    for (const other of others) expect(other.send).toHaveBeenCalledTimes(1);
    others.forEach((other, i) => other.resolve(`other ${i}`));
    await expect(Promise.all(sent)).resolves.toEqual([
      "first",
      "other 0",
      "other 1",
    ]);
  });

  it("fails the waiting requests unsent once the first is refused", async () => {
    const listener = vi.fn();
    const unsubscribe = subscribeRefusals(listener);
    const first = pending();
    const others = [pending(), pending(), pending()];
    const sent = [first, ...others].map((request) =>
      sendWithJwt("refused-b", request.send).catch((e) => e),
    );
    first.reject(refusal(401));

    const results = await Promise.all(sent);
    expect(results.map((e) => e.status)).toEqual([401, 401, 401, 401]);
    for (const other of others) expect(other.send).not.toHaveBeenCalled();
    expect(sendableJwt("refused-b")).toBe(false);
    expect(listener).toHaveBeenCalledTimes(1);

    // Never sent again.
    const later = pending();
    await expect(sendWithJwt("refused-b", later.send)).rejects.toMatchObject({
      status: 401,
    });
    expect(later.send).not.toHaveBeenCalled();
    expect(listener).toHaveBeenCalledTimes(1);
    unsubscribe();
  });

  it("sends a burst at once while Core took the token recently", async () => {
    await take("trusted-c");
    const requests = [pending(), pending(), pending()];
    const sent = requests.map((request) =>
      sendWithJwt("trusted-c", request.send),
    );
    await settle();
    for (const request of requests) expect(request.send).toHaveBeenCalled();
    requests.forEach((request) => request.resolve("ok"));
    await Promise.all(sent);
  });

  it("sends one request first again once the trust lapsed", async () => {
    await take("lapsed-d");
    const now = performance.now();
    vi.spyOn(performance, "now").mockReturnValue(now + TRUSTED_FOR_MS);
    const first = pending();
    const other = pending();
    const sent = [
      sendWithJwt("lapsed-d", first.send),
      sendWithJwt("lapsed-d", other.send),
    ];
    await settle();
    expect(first.send).toHaveBeenCalled();
    expect(other.send).not.toHaveBeenCalled();
    first.resolve("ok");
    other.resolve("ok");
    await Promise.all(sent);
    expect(other.send).toHaveBeenCalled();
  });

  it("lets the waiting requests go after a failure which isn't a refusal", async () => {
    const first = pending();
    const other = pending();
    const sent = [
      sendWithJwt("unlucky-e", first.send).catch((e) => e),
      sendWithJwt("unlucky-e", other.send),
    ];
    first.reject({ status: 502, result: {} });
    await settle();
    expect(other.send).toHaveBeenCalled();
    expect(sendableJwt("unlucky-e")).toBe(true);
    other.resolve("ok");
    await Promise.all(sent);
  });

  it("lets the waiting requests go when the first answer is slow", async () => {
    vi.useFakeTimers();
    const slow = pending();
    const other = pending();
    void sendWithJwt("slow-f", slow.send);
    const sent = sendWithJwt("slow-f", other.send);
    await vi.advanceTimersByTimeAsync(FIRST_ANSWER_WAIT_MS - 1);
    expect(other.send).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(1);
    expect(other.send).toHaveBeenCalled();
    other.resolve("ok");
    await expect(sent).resolves.toBe("ok");
    slow.resolve("late");
  });

  it("marks the token refused only on the given statuses", async () => {
    await expect(
      sendWithJwt("forbidden-g", () => Promise.reject(refusal(403))),
    ).rejects.toMatchObject({ status: 403 });
    expect(sendableJwt("forbidden-g")).toBe(true);
    await expect(
      sendWithJwt(
        "forbidden-g",
        () => Promise.reject(refusal(403)),
        [401, 403],
      ),
    ).rejects.toMatchObject({ status: 403 });
    expect(sendableJwt("forbidden-g")).toBe(false);
  });

  it("marks the token refused on Core's own answer only", async () => {
    // A proxy's / an auth gateway's 401 in front of Core carries no
    // `server` mark: it says nothing about the token.
    await expect(
      sendWithJwt("gateway-h", () =>
        Promise.reject({ status: 401, result: { error: "Unauthorized" } }),
      ),
    ).rejects.toMatchObject({ status: 401 });
    expect(sendableJwt("gateway-h")).toBe(true);
    // The refusal is the login tokens store's: shared with mogh_ui.
    await expect(
      sendWithJwt("store-i", () => Promise.reject(refusal(401))),
    ).rejects.toMatchObject({ status: 401 });
    expect(MoghAuth.LOGIN_TOKENS.isRefused("store-i")).toBe(true);
    MoghAuth.LOGIN_TOKENS.refuse("store-j");
    const request = vi.fn(async () => "never");
    await expect(sendWithJwt("store-j", request)).rejects.toMatchObject({
      status: 401,
    });
    expect(request).not.toHaveBeenCalled();
  });

  it("refuses no token which isn't there", async () => {
    const request = vi.fn(async () => "never");
    await expect(sendWithJwt("", request)).rejects.toMatchObject({
      status: 401,
    });
    expect(request).not.toHaveBeenCalled();
  });
});
