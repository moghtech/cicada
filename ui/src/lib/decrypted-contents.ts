import { holds, useMyAccess } from "@/lib/access";
import { awaitsKeyInitialization, useRead } from "@/lib/hooks";
import { useQueryClient } from "@tanstack/react-query";
import { Types } from "cicada_client";

/** The reads serving the decrypted contents a page shows: a secret's
 * value, a checkpoint's contents, a file's (by id, or by its place). */
type ContentsReadType = "GetSecret" | "GetCheckpoint" | "GetNode" | "FindNode";

/** One of them, with its params. */
export type ContentsRead = {
  [T in ContentsReadType]: {
    type: T;
    params: Extract<Types.ReadRequest, { type: T }>["params"];
  };
}[ContentsReadType];

/**
 * Where decrypted contents stand for the client:
 * - `hidden`: it does not hold their read (`file:read` /
 *   `secret:read`). A writer may still replace them unseen.
 * - `loading`: the read, or what decides whether it is made, is in
 *   flight.
 * - `keyMissing`: their encryption key awaits initialization (a
 *   Memory key after a Core restart, a key behind one, a Split key's
 *   part).
 * - `error`: the read failed otherwise (an unreachable KMS 503, an
 *   archived key 409, an undecryptable envelope 500). What the
 *   contents are is unknown: never shown, nor saved over, as empty.
 * - `ready`: `data` holds them (an empty string is real contents).
 */
export type ContentsState =
  "hidden" | "loading" | "keyMissing" | "error" | "ready";

/** The encryption key the contents are under. */
export interface ContentsKey {
  id: string | undefined;
  /** Its name: the listing's, else the one the record carries (a
   * client without `encryption_key:list` reads no listing). */
  name: string | undefined;
  /** The key as the listing has it (its kind, its parts), read only
   * where the contents do not tell its state: for a client without
   * their read, and for a key awaiting initialization. */
  listed: Types.EncryptionKeyEntity | undefined;
  /** Whether it is known to be loaded: a reader learns it from the
   * contents, anyone else from the listing. */
  loaded: boolean;
}

export interface DecryptedContents {
  state: ContentsState;
  /** The contents, once `ready`. */
  data: string | undefined;
  /** The failed read, while `error`. */
  error: unknown;
  key: ContentsKey;
  /** Reads the contents again (after the key's initialization). */
  reload: () => void;
}

/**
 * The decrypted contents of a file, secret or checkpoint, read where
 * the client holds their read (`readable`, known once `pending` is
 * over), and the state of their encryption key (`encryptionKey`, by
 * id, with the name the record carries).
 *
 * Core answers a file's and a secret's read (FindNode, GetNode,
 * GetSecret, FindSecret) with a 409 while their key awaits
 * initialization, rather than the record without its data (a file
 * holding no data answers without any: empty); a checkpoint's read
 * answers without its data then. Any other failure is the read's
 * error, shown as one.
 */
export function useDecryptedContents(
  read: ContentsRead,
  {
    readable,
    pending = false,
    encryptionKey,
    encryptionKeyName,
  }: {
    readable: boolean;
    pending?: boolean;
    /** Unknown (undefined): the one the answer carries. */
    encryptionKey: string | undefined;
    encryptionKeyName?: string;
  },
): DecryptedContents {
  const query = useRead(read.type, read.params, {
    enabled: readable && !pending,
  });
  const answer = query.data as
    | {
        data?: string | null;
        encryption_key?: string;
        encryption_key_name?: string;
      }
    | null
    | undefined;
  const fileRead = read.type === "FindNode" || read.type === "GetNode";

  let state: ContentsState;
  let data: string | undefined;
  if (pending) {
    state = "loading";
  } else if (!readable) {
    state = "hidden";
  } else if (awaitsKeyInitialization(query.error)) {
    state = "keyMissing";
  } else if (query.isError) {
    state = "error";
  } else if (query.isPending) {
    state = "loading";
  } else if (typeof answer?.data === "string") {
    state = "ready";
    data = answer.data;
  } else if (fileRead && answer) {
    state = "ready";
    data = "";
  } else {
    // A checkpoint without its data: its key awaits initialization.
    state = "keyMissing";
  }

  // The key the caller names, else the one the answer carries.
  const keyId = encryptionKey ?? answer?.encryption_key;
  const keyName = encryptionKeyName || answer?.encryption_key_name;

  // The listing tells the key's state to a client without the read,
  // and names a key awaiting initialization (its kind decides what
  // the notice offers). It takes `encryption_key:list`: without it
  // the key's state stays unknown, and its name is the record's.
  const access = useMyAccess();
  const needed = !pending && !!keyId && (!readable || state === "keyMissing");
  const listed = useRead(
    "ListEncryptionKeys",
    { limit: 0 },
    { enabled: needed && holds(access, "encryption_key:list") },
  ).data?.find((key) => key.id === keyId);
  if (state === "hidden" && listed?.initialized === false) {
    state = "keyMissing";
  }

  const qc = useQueryClient();
  return {
    state,
    data,
    error: state === "error" ? query.error : undefined,
    key: {
      id: keyId,
      name: listed?.name ?? (keyName || undefined),
      listed,
      loaded: readable ? state === "ready" : listed?.initialized === true,
    },
    reload: () =>
      void qc.invalidateQueries({ queryKey: [read.type, read.params] }),
  };
}
