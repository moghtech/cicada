import { CICADA_BASE_URL } from "@/lib/base-url";
import {
  useMutation,
  useQuery,
  useQueryClient,
  type UseMutationOptions,
  type UseQueryOptions,
} from "@tanstack/react-query";
import {
  CicadaClient,
  Types,
  MoghAuth,
  type ReadResponses,
  type WriteResponses,
} from "cicada_client";
import { useEffect, useMemo, useRef, useSyncExternalStore } from "react";
import { sendableJwt, sendWithJwt, subscribeRefusals } from "@/lib/session";
import { useDebouncedValue } from "@mantine/hooks";
import { notifications } from "@mantine/notifications";

/** The browser's login tokens store. The auth client leaves it
 * unset where `localStorage` is unavailable, which no app code
 * path expects: better one clear error than a bare `undefined`. */
export function loginTokens() {
  const tokens = MoghAuth.LOGIN_TOKENS;
  if (!tokens) {
    throw new Error(
      "MoghAuth.LOGIN_TOKENS is unset: localStorage is unavailable.",
    );
  }
  return tokens;
}

/**
 * A client sending `jwt`, by default this tab's current token. Its
 * requests go through this tab's session (see `lib/session.ts`): one
 * with a token Core refused fails unsent.
 */
export function cicada_client(jwt = loginTokens().jwt()) {
  const client = CicadaClient(CICADA_BASE_URL, {
    type: "jwt",
    params: { jwt },
  });
  return {
    ...client,
    // A 403 elsewhere refuses the request (a member's admin read),
    // but `/user`'s refuses the session (eg. outside the user's
    // ip whitelist).
    getUser: () => sendWithJwt(jwt, client.getUser, [401, 403]),
    read: <
      T extends Types.ReadRequest["type"],
      Req extends Extract<Types.ReadRequest, { type: T }>,
    >(
      type: T,
      params: Req["params"],
    ) => sendWithJwt(jwt, () => client.read<T, Req>(type, params)),
    write: <
      T extends Types.WriteRequest["type"],
      Req extends Extract<Types.WriteRequest, { type: T }>,
    >(
      type: T,
      params: Req["params"],
    ) => sendWithJwt(jwt, () => client.write<T, Req>(type, params)),
  };
}

/**
 * This tab's session token, `""` when signed out or once Core
 * refused it. Re-renders on every change of the login tokens, in
 * this tab or in another one (the tokens are shared by the tabs,
 * and a sign out in another tab signs this tab out too), and when
 * Core refuses the token.
 */
export function useSendableJwt() {
  return useSyncExternalStore(subscribeSendableJwt, sendableJwtSnapshot);
}

function subscribeSendableJwt(listener: () => void) {
  const unsubscribeTokens = loginTokens().subscribe(listener);
  const unsubscribeRefusals = subscribeRefusals(listener);
  return () => {
    unsubscribeTokens();
    unsubscribeRefusals();
  };
}

function sendableJwtSnapshot() {
  const jwt = loginTokens().jwt();
  return sendableJwt(jwt) ? jwt : "";
}

/** The signed in users, this tab's current one first. Re-renders
 * on sign ins / outs, in this tab or in another one. */
export function useAccounts() {
  const tokens = loginTokens();
  // `accounts()` gives a new array per call, which can't be a
  // `useSyncExternalStore` snapshot: its content can.
  const snapshot = useSyncExternalStore(tokens.subscribe, () =>
    JSON.stringify(tokens.accounts()),
  );
  return useMemo(
    () => JSON.parse(snapshot) as MoghAuth.LoginToken[],
    [snapshot],
  );
}

/** The user id of this tab's current token, if signed in. */
function useCurrentUserId() {
  const tokens = loginTokens();
  return useSyncExternalStore(tokens.subscribe, () => {
    const jwt = tokens.jwt();
    return jwt
      ? tokens.accounts().find((account) => account.jwt === jwt)?.user_id
      : undefined;
  });
}

/**
 * Drops the cached queries (and the variables of past writes) when
 * this tab's user changes: signed out, here or in another tab, or
 * another account. They hold the user's data, decrypted secrets
 * included, which must neither outlive the session nor show for
 * the next user until the refetch. Call it once, at the top of the
 * app (inside the query client provider).
 */
export function useResetOnUserChange() {
  const qc = useQueryClient();
  const userId = useCurrentUserId();
  const previous = useRef(userId);
  useEffect(() => {
    if (previous.current === userId) return;
    const signedIn = previous.current !== undefined;
    previous.current = userId;
    // Nothing is cached for a user while signed out.
    if (!signedIn) return;
    qc.getMutationCache().clear();
    // Refetches what is still mounted, with the new token.
    qc.resetQueries();
  }, [qc, userId]);
}

/**
 * The signed in user. A token Core refused isn't sent again (see
 * `lib/session.ts`), a new one (a login, another account) is.
 * `refetchInterval` is for the one observer which keeps the user
 * current (`RequireAuth`): an interval per observer would poll once
 * per mounted user of the hook.
 */
export function useUser(
  options?: Pick<
    UseQueryOptions<Types.UserEntity, unknown, Types.UserEntity, string[]>,
    "refetchInterval"
  >,
) {
  const jwt = useSendableJwt();
  return useQuery({
    queryKey: ["GetUser"],
    queryFn: () => cicada_client().getUser(),
    refetchInterval: options?.refetchInterval,
    enabled: !!jwt,
  });
}

/**
 * Ends this tab's session when Core refuses its token, whichever
 * request it refused: the queries in flight are cancelled and the
 * signed in user dropped, so the app goes to the login page (and the
 * login page doesn't take the user for signed in). Call it once, at
 * the top of the app (inside the query client provider).
 */
export function useEndSessionOnRefusal() {
  const qc = useQueryClient();
  useEffect(
    () =>
      subscribeRefusals(() => {
        void qc.cancelQueries();
        void qc.resetQueries({ queryKey: ["GetUser"] });
      }),
    [qc],
  );
}

export function useUserInvalidate() {
  const qc = useQueryClient();
  return () => {
    qc.invalidateQueries({ queryKey: ["GetUser"] });
  };
}

//

export function useRead<
  T extends Types.ReadRequest["type"],
  R extends Extract<Types.ReadRequest, { type: T }>,
  P extends R["params"],
  C extends Omit<
    UseQueryOptions<
      ReadResponses[R["type"]],
      unknown,
      ReadResponses[R["type"]],
      (T | P)[]
    >,
    "queryFn" | "queryKey"
  >,
>(type: T, params: P, config?: C) {
  const jwt = useSendableJwt();
  return useQuery({
    queryKey: [type, params],
    queryFn: () => cicada_client().read<T, R>(type, params),
    ...config,
    // Composed after the spread so a caller's `enabled` cannot
    // clobber the JWT gate.
    enabled: !!jwt && (config?.enabled ?? true),
  });
}

export function useInvalidate() {
  const qc = useQueryClient();
  return <
    Type extends Types.ReadRequest["type"],
    Params extends Extract<Types.ReadRequest, { type: Type }>["params"],
  >(
    ...keys: Array<[Type] | [Type, Params]>
  ) => keys.forEach((key) => qc.invalidateQueries({ queryKey: key }));
}

//

/**
 * A failed request, as the clients reject: the http status (`1`
 * when Core wasn't reached) and the error body `{ error, trace }`.
 */
export type RequestError = Partial<MoghAuth.RequestError>;

export function useWrite<
  T extends Types.WriteRequest["type"],
  R extends Extract<Types.WriteRequest, { type: T }>,
  P extends R["params"],
  C extends Omit<
    UseMutationOptions<WriteResponses[R["type"]], unknown, P, unknown>,
    "mutationKey" | "mutationFn"
  >,
>(type: T, config?: C) {
  return useMutation({
    mutationKey: [type],
    mutationFn: (params: P) => cicada_client().write<T, R>(type, params),
    ...config,
    // Composed after the spread so a caller's `onError` extends
    // (not clobbers) the notification.
    onError: (e: RequestError, v, r, c) => {
      notifyWriteError(type, e);
      config?.onError && config.onError(e, v, r, c);
    },
  });
}

type WriteType = Types.WriteRequest["type"];
type WriteParams<T extends WriteType> = Extract<
  Types.WriteRequest,
  { type: T }
>["params"];

/** Sends any write request; the response type follows the
 * request type. */
export type WriteAny = <T extends WriteType>(
  type: T,
  params: WriteParams<T>,
) => Promise<WriteResponses[T]>;

/**
 * One mutation for write requests of varying types: the request
 * type is a mutation variable rather than fixed per hook, for
 * pages acting on many kinds of resource (the archive). Same
 * failure notification as [useWrite]; `write` sends a request with
 * its response typed by the request type.
 */
export function useWriteAny<
  C extends Omit<
    UseMutationOptions<
      WriteResponses[WriteType],
      unknown,
      Types.WriteRequest,
      unknown
    >,
    "mutationKey" | "mutationFn"
  >,
>(config?: C) {
  const mutation = useMutation({
    mutationKey: ["WriteAny"],
    mutationFn: ({ type, params }: Types.WriteRequest) =>
      cicada_client().write(type, params),
    ...config,
    onError: (e: RequestError, v, r, c) => {
      notifyWriteError(v.type, e);
      config?.onError && config.onError(e, v, r, c);
    },
  });
  const { mutateAsync } = mutation;
  const write = useMemo<WriteAny>(
    () => (type, params) =>
      // The response of a request of type T is WriteResponses[T]
      // (as `cicada_client().write` types it); the mutation only
      // sees the union over all request types.
      mutateAsync({ type, params } as Types.WriteRequest) as Promise<
        WriteResponses[typeof type]
      >,
    [mutateAsync],
  );
  return { ...mutation, write };
}

/**
 * The message of a failed request (a read's query error, or a
 * write's rejection): the error, then its trace, which often holds
 * the cause (eg. the provider a mapping failed to enumerate on
 * being unreachable). `fallback` stands in for a missing error.
 */
export function requestErrorMessage(e: unknown, fallback: string): string {
  const { error = fallback, trace } = requestErrorBody(e);
  return [error, ...errorTrace(error, trace)].join(" | ");
}

/**
 * The error body of a failed request, kept to its declared shape:
 * `error` only when a non empty string, `trace` only its non empty
 * strings. Core always answers so, and the Cicada client now
 * normalizes a foreign body (a proxy's or gateway's, eg.
 * `{ "error": { "code": 403 } }`) into that shape too, like the auth
 * client does; this stays as a guard, since a body rendered raw
 * would crash the page or the notification showing it.
 */
export function requestErrorBody(e: unknown): {
  error?: string;
  trace: string[];
} {
  const result: unknown = (e as { result?: unknown } | null | undefined)
    ?.result;
  if (!result || typeof result !== "object") return { trace: [] };
  const { error, trace } = result as { error?: unknown; trace?: unknown };
  return {
    error: typeof error === "string" && error ? error : undefined,
    trace: Array.isArray(trace)
      ? trace.filter(
          (entry): entry is string => typeof entry === "string" && !!entry,
        )
      : [],
  };
}

/** The message of a request refused as FORBIDDEN (403), for a page
 * to keep showing why; `undefined` for any other failure. */
export function forbiddenMessage(e: unknown): string | undefined {
  return (e as RequestError | undefined)?.status === 403
    ? requestErrorMessage(e, "Forbidden.")
    : undefined;
}

/**
 * The trace entries an error message does not already contain. A
 * failure the auth rate limiter counted carries its causes twice:
 * in the message (`Invalid api key | You have 4 attempts
 * remaining`) and again as the trace below it.
 */
export function errorTrace(error: string, trace?: string[]): string[] {
  return (trace ?? []).filter((entry) => !error.includes(entry));
}

/** The failure notification of a write request. */
function notifyWriteError(type: WriteType, e: RequestError) {
  console.log("Write error:", e);
  const { error = "Unknown error. See console.", trace } = requestErrorBody(e);
  const message = [error, ...errorTrace(error, trace)]
    .map((msg) => msg[0].toUpperCase() + msg.slice(1))
    .join(" | ");
  notifications.show({
    title: `Write request ${type} failed`,
    message: `${message} | See console for details`,
    color: "red",
  });
}

export function useSetTitle(more?: string) {
  const info = useRead("GetCoreInfo", {}).data;
  const title = more ? `${more} | ${info?.title}` : info?.title;
  useEffect(() => {
    if (title) {
      document.title = title;
    }
  }, [title]);
}

/** Whether a group reads the environment and the filesystem named
 * like it without a policy (implied group access, which Core's
 * config can disable). False until Core's info has loaded. */
export function useImpliedGroupAccess(): boolean {
  return useRead("GetCoreInfo", {}).data?.implied_group_access ?? false;
}

// ============== SELECTORS ==============

/** The option page size for search driven selector dropdowns. */
const SELECTOR_LIMIT = 10;

/**
 * Server-driven option search for selector dropdowns: the
 * (debounced) search input becomes the request's `terms`, options
 * capped at [SELECTOR_LIMIT]. Spread the result into the List*
 * request params.
 */
export function useSelectorSearch(search: string) {
  const [debounced] = useDebouncedValue(search, 200);
  const terms = useMemo(
    () => debounced.split(" ").filter(Boolean),
    [debounced],
  );
  return { terms, limit: SELECTOR_LIMIT };
}

/** Whether the encryption key `id` is initialized, `undefined`
 * while unknown. Read from the one key listing the links and rows
 * showing a key's state share (keys are few), and only for an id. */
export function useKeyInitialized(id: string | undefined) {
  return useRead(
    "ListEncryptionKeys",
    { limit: 0 },
    { enabled: !!id },
  ).data?.find((key) => key.id === id)?.initialized;
}

/** The folders containing `node`, walked up its parent chain:
 * the root's child first, the root itself left out. */
export async function fetchNodeAncestors(node: {
  filesystem: string;
  parent: number;
}): Promise<{ inode: number; name: string }[]> {
  const chain: { inode: number; name: string }[] = [];
  let parent = node.parent;
  while (parent > 1) {
    const n = await cicada_client().read("FindNode", {
      filesystem: node.filesystem,
      inode: parent,
      interpolated: false,
    });
    chain.unshift({ inode: n.inode, name: n.name });
    parent = n.parent;
  }
  return chain;
}

/** The node's ancestor folders ([fetchNodeAncestors]). Shared by
 * the breadcrumbs and the repo deep links (same query key, so the
 * walk runs once per node). Keyed under `FindNode`, the reads it is
 * made of: a rename or move invalidating those refreshes it too. */
export function useNodeAncestors(node: Types.NodeEntity | undefined) {
  const jwt = useSendableJwt();
  return useQuery({
    queryKey: ["FindNode", "ancestors", node?.filesystem, node?.inode],
    enabled: !!jwt && !!node,
    queryFn: () => fetchNodeAncestors(node!),
  });
}
