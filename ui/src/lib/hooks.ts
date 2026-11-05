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
import { sendWithJwt, subscribeRefusals } from "@/lib/session";
import { searchTerms } from "@/lib/search";
import { useDebouncedValue } from "@mantine/hooks";
import { notifications } from "@mantine/notifications";
import {
  errorNotificationMessage,
  handleReauthenticationRequired,
} from "mogh_ui";

/**
 * A client sending `jwt`, by default this tab's current token. Its
 * requests go through this tab's session (see `lib/session.ts`): one
 * with a token Core refused fails unsent.
 */
export function cicada_client(jwt = MoghAuth.LOGIN_TOKENS.jwt()) {
  const client = CicadaClient(CICADA_BASE_URL, {
    type: "jwt",
    params: { jwt },
  });
  return {
    ...client,
    // A 403 elsewhere refuses the request (a read the member
    // lacks the capability for), but `/user`'s refuses the session
    // (eg. outside the user's ip whitelist).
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
  // The store's `subscribe` listeners hear its refusals too.
  const tokens = MoghAuth.LOGIN_TOKENS;
  return useSyncExternalStore(tokens.subscribe, tokens.sendableJwt);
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
        if (MoghAuth.LOGIN_TOKENS.sendableJwt()) {
          // Another token than this tab's was refused: this tab's
          // session goes on, its user is only read again.
          void qc.resetQueries({ queryKey: ["GetUser"] });
          return;
        }
        // This tab's session ended. What it read (decrypted secrets
        // and file contents among it) and what it wrote must not
        // outlive it, as on a sign out or a user change.
        qc.getMutationCache().clear();
        void qc.resetQueries();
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

/**
 * The reads answering with decrypted secret material: a secret's
 * value, an env file, a file's contents (a node, a checkpoint).
 */
const DECRYPTING_READS: ReadonlySet<Types.ReadRequest["type"]> = new Set<
  Types.ReadRequest["type"]
>([
  "GetSecret",
  "GetEnvironmentEnvFile",
  "FindNode",
  "GetNode",
  "GetCheckpoint",
]);

/** Whether `type` answers with decrypted secret material. */
export function decryptingRead(type: Types.ReadRequest["type"]): boolean {
  return DECRYPTING_READS.has(type);
}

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
  const qc = useQueryClient();
  const decrypting = decryptingRead(type);
  const enabled = !!jwt && (config?.enabled ?? true);
  // A decrypted read is kept only while it is shown: dropped as soon
  // as no component reads it (rather than after 5 minutes), and
  // removed once its reader turns it off (a viewer closed, the
  // session ended) although the component stays.
  const keyHash = decrypting ? JSON.stringify(params) : "";
  useEffect(() => {
    if (decrypting && !enabled) {
      qc.removeQueries({ queryKey: [type, params], exact: true });
    }
    // `params` by value (`keyHash`), as the query key is hashed.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [qc, decrypting, enabled, type, keyHash]);
  return useQuery({
    queryKey: [type, params],
    queryFn: () => cicada_client().read<T, R>(type, params),
    ...(decrypting ? { gcTime: 0 } : {}),
    ...config,
    // Composed after the spread so a caller's `enabled` cannot
    // clobber the JWT gate.
    enabled,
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
  const forget = useRef<Forget>({ inFlight: 0, reset: () => {} });
  const mutation = useMutation({
    mutationKey: [type],
    mutationFn: (params: P) => cicada_client().write<T, R>(type, params),
    ...config,
    onMutate: (variables, context) => {
      forget.current.inFlight++;
      return config?.onMutate?.(variables, context);
    },
    // Composed after the spread so a caller's `onError` extends
    // (not clobbers) the notification. A refusal for an old login is
    // no failure of the write (see [handleWriteError]).
    onError: (e: RequestError, v, r, c) => {
      if (handleWriteError(type, e)) config?.onError?.(e, v, r, c);
    },
    onSettled: async (data, error, variables, result, context) => {
      try {
        await config?.onSettled?.(data, error, variables, result, context);
      } finally {
        forgetSettled(forget.current);
      }
    },
  });
  forget.current.reset = mutation.reset;
  return mutation;
}

/** A write mutation's writes in flight, and how to reset it. */
type Forget = { inFlight: number; reset: () => void };

/**
 * Lets go of a write once it settled and the caller's callbacks ran
 * (the last one in flight, when several overlap): its params and
 * response (a credential, a secret's value, a private key shown once,
 * which the form showing it keeps in its own state) leave the
 * mutation's observer, and with nothing observing it the mutation
 * cache drops the mutation at once (`newQueryClient`). Nothing reads
 * a finished write's `data`, `error` or `variables`; a per call
 * callback (`mutate(params, { onSuccess })`) would not run either, so
 * the callbacks go in the hook's options.
 */
function forgetSettled(forget: Forget) {
  forget.inFlight = Math.max(0, forget.inFlight - 1);
  if (forget.inFlight === 0) forget.reset();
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
  const forget = useRef<Forget>({ inFlight: 0, reset: () => {} });
  const mutation = useMutation({
    mutationKey: ["WriteAny"],
    mutationFn: ({ type, params }: Types.WriteRequest) =>
      cicada_client().write(type, params),
    ...config,
    onMutate: (variables, context) => {
      forget.current.inFlight++;
      return config?.onMutate?.(variables, context);
    },
    onError: (e: RequestError, v, r, c) => {
      if (handleWriteError(v.type, e)) config?.onError?.(e, v, r, c);
    },
    onSettled: async (data, error, variables, result, context) => {
      try {
        await config?.onSettled?.(data, error, variables, result, context);
      } finally {
        forgetSettled(forget.current);
      }
    },
  });
  forget.current.reset = mutation.reset;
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

/**
 * Whether a read was refused because the encryption key of what it
 * reads awaits initialization: Core answers a read of a file's
 * contents (GetNode, FindNode) so, a 409 naming the key and the file
 * with the cause "Encryption key not initialized", rather than the
 * file without its data, which a client could take for an empty file.
 */
export function awaitsKeyInitialization(e: unknown): boolean {
  if ((e as RequestError | undefined)?.status !== 409) return false;
  const { error, trace } = requestErrorBody(e);
  return (
    !!error?.includes("awaits initialization") ||
    trace.includes("Encryption key not initialized")
  );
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

/**
 * Handles a write's refusal, returning whether the write failed
 * (for the caller's `onError` to run). Core gates some writes (those
 * granting lasting access: an admin user, onboarding / recovery keys,
 * device keys, enabling or widening a user or key) behind a recent
 * login for a session: one logged in too long ago is refused (403
 * "Reauthentication required"). That is no failure of the write:
 * mogh_ui's prompt takes it, as for the auth api's own requests (the
 * "Log in again to continue" notification, then the login page and
 * back), and neither the failure notification nor the caller's
 * `onError` (a failure's own handling, eg. a page locking on a 403)
 * runs. `onSettled` and a `mutateAsync` rejection still do. Anything
 * else is notified ([notifyWriteError]).
 */
function handleWriteError(type: WriteType, e: RequestError): boolean {
  if (handleReauthenticationRequired(e)) return false;
  notifyWriteError(type, e);
  return true;
}

/** The failure notification of a write request: mogh_ui's message
 * (the error, the causes it doesn't already show, the console
 * pointer), as the auth api's own requests notify. */
function notifyWriteError(type: WriteType, e: RequestError) {
  console.log("Write error:", e);
  notifications.show({
    title: `Write request ${type} failed`,
    message: errorNotificationMessage(e),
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
 * like it, and its users use the encryption key named like it
 * through the WrapKey / UnwrapKey API, without a policy (implied
 * group access), which Core's config can turn off for everyone, or
 * for users / devices alone. */
export interface ImpliedGroupAccess {
  /** For users. */
  users: boolean;
  /** For devices. */
  devices: boolean;
}

/** Core's implied group access, off for both until its info has
 * loaded. */
export function useImpliedGroupAccess(): ImpliedGroupAccess {
  const info = useRead("GetCoreInfo", {}).data;
  return {
    users: info?.user_implied_group_access ?? false,
    devices: info?.device_implied_group_access ?? false,
  };
}

/** Who reads by group name, to start a sentence with ("Users and
 * devices", "Users" or "Devices"), or null while nobody does. */
export function impliedGroupAccessSubjects({
  users,
  devices,
}: ImpliedGroupAccess): string | null {
  return users && devices
    ? "Users and devices"
    : users
      ? "Users"
      : devices
        ? "Devices"
        : null;
}

// ============== SELECTORS ==============

/** The option page size for search driven selector dropdowns. */
const SELECTOR_LIMIT = 10;

/**
 * Server-driven option search for selector dropdowns: the
 * (debounced) search input becomes the request's `terms` (within
 * Core's bounds, `searchTerms`), options capped at [SELECTOR_LIMIT].
 * Spread the result into the List* request params.
 */
export function useSelectorSearch(search: string) {
  const [debounced] = useDebouncedValue(search, 200);
  const terms = useMemo(() => searchTerms(debounced), [debounced]);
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

/** A Split key's part: the key holding one share of its master key. */
export interface SplitKeyPart {
  id: string;
  /** The name the Split key's record carries, following renames. */
  name: string;
  /** The part as the client lists it, with its state. Unknown for a
   * key the client does not list. */
  listed?: Types.EncryptionKeyEntity;
}

/** The parts of the Split key `key` (none for another kind), in
 * order, each looked up in the key listing ([useKeyInitialized]):
 * `pending` until the listing answers. */
export function useSplitKeyParts(key: Types.EncryptionKeyEntity | undefined): {
  parts: SplitKeyPart[];
  pending: boolean;
} {
  const ids = key?.parts ?? [];
  const { data: keys, isPending } = useRead(
    "ListEncryptionKeys",
    { limit: 0 },
    { enabled: ids.length > 0 },
  );
  return {
    parts: ids.map((id, index) => ({
      id,
      name: key?.part_names?.[index] ?? id,
      listed: keys?.find((listed) => listed.id === id),
    })),
    // A refused listing settles too: every part's state is unknown.
    pending: ids.length > 0 && isPending,
  };
}

/** The parts listed as not loaded: what an unloaded Split key waits
 * for. A part the client does not list is left out, its state
 * unknown. */
export function waitingParts(parts: SplitKeyPart[]): SplitKeyPart[] {
  return parts.filter((part) => part.listed && !part.listed.initialized);
}

/** The folders containing `node`, walked up its parent chain:
 * the root's child first, the root itself left out. Each folder's
 * metadata is enough (FindNodeMetadata): it decrypts nothing, and a
 * client listing the files (`file:list`) reads it. */
export async function fetchNodeAncestors(node: {
  filesystem: string;
  parent: number;
}): Promise<{ inode: number; name: string }[]> {
  const chain: { inode: number; name: string }[] = [];
  let parent = node.parent;
  while (parent > 1) {
    const n = await cicada_client().read("FindNodeMetadata", {
      filesystem: node.filesystem,
      inode: parent,
    });
    chain.unshift({ inode: n.inode, name: n.name });
    parent = n.parent;
  }
  return chain;
}

/** The node's ancestor folders ([fetchNodeAncestors]). Shared by
 * the breadcrumbs and the repo deep links (same query key, so the
 * walk runs once per node). Keyed under `FindNodeMetadata`, the
 * reads it is made of: a rename or move invalidating those
 * refreshes it too. */
export function useNodeAncestors(
  node: { filesystem: string; inode: number; parent: number } | undefined,
) {
  const jwt = useSendableJwt();
  return useQuery({
    queryKey: ["FindNodeMetadata", "ancestors", node?.filesystem, node?.inode],
    enabled: !!jwt && !!node,
    queryFn: () => fetchNodeAncestors(node!),
  });
}
