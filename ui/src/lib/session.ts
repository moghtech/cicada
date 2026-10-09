import { MoghAuth } from "cicada_client";

/*
 * This tab's session, kept from tripping Core's per ip auth rate
 * limit. Every request failing auth counts against it, but one whose
 * token only expired: after a few per window everything from the ip
 * is refused until the window passes, logins included, and so are
 * the other clients behind the same address. A session tends to end
 * with many requests going out at once: the polls which fire
 * together meet a token Core no longer takes (Core restarted without
 * a set `jwt_secret`, the user was disabled or deleted), or the tab
 * regains focus after the token expired (every active query
 * refetches). So:
 *
 * - a token Core refused is never sent again: a request which would
 *   send it fails at once, as Core's 401 would. The refusal is kept
 *   by the login tokens store (`MoghAuth.LOGIN_TOKENS.refuse`), which
 *   mogh_ui's queries (the auth api, the supporter) read too: they
 *   stop with the app's. Only Core's own answer refuses a token
 *   (`MoghAuth.isTokenRefusal`), never a proxy's or an auth gateway's
 *   401 / 403;
 * - while no recent answer showed that Core takes the token, one
 *   request goes first and the others wait for its answer. Core
 *   refuses a token before doing any work, so a refusal comes back
 *   fast: a slow answer means the token was taken, and the wait is
 *   capped.
 */

/** How long an answer showing that Core takes the token is trusted.
 * Shorter than the shortest poll (the notifications', 10 s), so the
 * polls firing together go out after one of them came back. */
export const TRUSTED_FOR_MS = 5_000;

/** The longest a request waits for the answer to the first one. */
export const FIRST_ANSWER_WAIT_MS = 1_000;

/** The token of Core's last answer, and when (`performance.now()`,
 * which unlike the wall clock never goes back). */
let taken: { jwt: string; at: number } | undefined;
/** The request in flight the others wait for. */
let first: { jwt: string; answered: Promise<void> } | undefined;

/** Whether there is a token, and Core hasn't refused it. */
export function sendableJwt(jwt: string): boolean {
  return !!jwt && !MoghAuth.LOGIN_TOKENS.isRefused(jwt);
}

/** Calls `listener` whenever Core refuses a token, as seen by any
 * user of the login tokens store. */
export function subscribeRefusals(listener: () => void): () => void {
  return MoghAuth.LOGIN_TOKENS.subscribeRefusals(listener);
}

/**
 * Sends `request`, which is made with `jwt`, unless Core refused the
 * token. When no answer showed recently that Core takes it, the
 * request goes first, or waits for the answer to the one which did.
 * Core's own failure with a status in `refusedOn` marks the token
 * refused.
 */
export async function sendWithJwt<T>(
  jwt: string,
  request: () => Promise<T>,
  refusedOn: readonly number[] = [401],
): Promise<T> {
  if (!sendableJwt(jwt)) throw refusal();
  if (!trusted(jwt)) {
    const pending = first;
    if (pending?.jwt !== jwt) return sendFirst(jwt, request, refusedOn);
    await answerOrTimeout(pending.answered);
    if (!sendableJwt(jwt)) throw refusal();
  }
  return send(jwt, request, refusedOn);
}

function trusted(jwt: string) {
  return taken?.jwt === jwt && performance.now() - taken.at < TRUSTED_FOR_MS;
}

function sendFirst<T>(
  jwt: string,
  request: () => Promise<T>,
  refusedOn: readonly number[],
): Promise<T> {
  const sent = send(jwt, request, refusedOn);
  const current = { jwt, answered: sent.then(noop, noop) };
  first = current;
  void current.answered.then(() => {
    if (first === current) first = undefined;
  });
  return sent;
}

async function send<T>(
  jwt: string,
  request: () => Promise<T>,
  refusedOn: readonly number[],
): Promise<T> {
  try {
    const result = await request();
    taken = { jwt, at: performance.now() };
    return result;
  } catch (e) {
    if (MoghAuth.isTokenRefusal(e, refusedOn)) refuse(jwt);
    throw e;
  }
}

function refuse(jwt: string) {
  if (taken?.jwt === jwt) taken = undefined;
  MoghAuth.LOGIN_TOKENS.refuse(jwt);
}

async function answerOrTimeout(answered: Promise<void>) {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<void>((resolve) => {
    timer = setTimeout(resolve, FIRST_ANSWER_WAIT_MS);
  });
  try {
    await Promise.race([answered, timeout]);
  } finally {
    clearTimeout(timer);
  }
}

/** What a request with a refused token fails with, unsent: the 401
 * Core would answer, without the mark of Core's own answer (`server`),
 * so it refuses nothing again. */
function refusal(): MoghAuth.RequestError {
  return {
    status: 401,
    result: { error: "The session has ended, log in again", trace: [] },
  };
}

function noop() {}
