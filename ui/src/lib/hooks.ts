import { CICADA_BASE_URL } from "@/main";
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
import { useEffect, useMemo } from "react";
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

export function cicada_client() {
  return CicadaClient(CICADA_BASE_URL, {
    type: "jwt",
    params: { jwt: loginTokens().jwt() },
  });
}

export function useUser() {
  const userReset = useUserReset();
  const hasJwt = !!loginTokens().jwt();

  const query = useQuery({
    queryKey: ["GetUser"],
    queryFn: () => cicada_client().getUser(),
    refetchInterval: 30_000,
    enabled: hasJwt,
  });

  useEffect(() => {
    if (query.data && query.error) {
      userReset();
    }
  }, [query.data, query.error]);

  return query;
}

export function useUserInvalidate() {
  const qc = useQueryClient();
  return () => {
    qc.invalidateQueries({ queryKey: ["GetUser"] });
  };
}

function useUserReset() {
  const qc = useQueryClient();
  return () => {
    qc.resetQueries({ queryKey: ["GetUser"] });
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
  const hasJwt = !!loginTokens().jwt();
  return useQuery({
    queryKey: [type, params],
    queryFn: () => cicada_client().read<T, R>(type, params),
    ...config,
    // Composed after the spread so a caller's `enabled` cannot
    // clobber the JWT gate.
    enabled: hasJwt && (config?.enabled ?? true),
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
    onError: (
      e: { result?: { error?: string; trace?: string[] } },
      v,
      r,
      c,
    ) => {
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
    onError: (
      e: { result?: { error?: string; trace?: string[] } },
      v,
      r,
      c,
    ) => {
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
  const result = (
    e as { result?: { error?: string; trace?: string[] } } | undefined
  )?.result;
  const error = result?.error || fallback;
  return [error, ...errorTrace(error, result?.trace)].join(" | ");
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
function notifyWriteError(
  type: WriteType,
  e: { result?: { error?: string; trace?: string[] } },
) {
  console.log("Write error:", e);
  const msg = e.result?.error || "Unknown error. See console.";
  const detail = errorTrace(msg, e.result?.trace)
    .map((msg) => msg[0].toUpperCase() + msg.slice(1))
    .join(" | ");
  let msg_log = msg[0].toUpperCase() + msg.slice(1) + " | ";
  if (detail) {
    msg_log += detail + " | ";
  }
  notifications.show({
    title: `Write request ${type} failed`,
    message: `${msg_log}See console for details`,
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

/** The node's ancestor folders (excluding the root), walked up
 * the parent chain. Shared by the breadcrumbs and the repo deep
 * links (same query key, so the walk runs once per node). */
export function useNodeAncestors(node: Types.NodeEntity | undefined) {
  return useQuery({
    queryKey: ["NodeAncestors", node?.filesystem, node?.inode],
    enabled: !!node,
    queryFn: async () => {
      const chain: { inode: number; name: string }[] = [];
      let parent = node!.parent;
      while (parent > 1) {
        const n = await cicada_client().read("FindNode", {
          filesystem: node!.filesystem,
          inode: parent,
          interpolated: false,
        });
        chain.unshift({ inode: n.inode, name: n.name });
        parent = n.parent;
      }
      return chain;
    },
  });
}
