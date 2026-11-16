import InitializeEncryptionKey from "@/components/initialize-encryption-key";
import PartLink from "@/components/part-link";
import { allows, useMyAccess } from "@/lib/access";
import { useSplitKeyParts, waitingParts } from "@/lib/hooks";
import { Group, Stack, Text } from "@mantine/core";
import { Types } from "cicada_client";

/**
 * What a page shows in place of data it could not decrypt, its
 * encryption key not being loaded (a Memory key after a Core restart,
 * an unreachable KMS, a Split key's part). A Memory key takes its
 * material again here, from a client holding
 * `encryption_key:initialize` on it only (Core refuses
 * InitializeEncryptionKey to anyone else, so nobody else is asked for
 * the key material): everyone else is told what it takes. A Split key
 * names the parts it waits for, each initialized the same way. A key
 * the client does not list (no `encryption_key:list`) is named by
 * `name`, the one the record carries, its kind unknown.
 */
export default function MissingKeyNotice({
  encryptionKey,
  name,
  onInit,
}: {
  /** The key, when the listing names it. */
  encryptionKey: Types.EncryptionKeyEntity | undefined;
  /** The key's name as the record carries it, shown while the
   * listing does not name the key. */
  name?: string;
  /** After an initialization: read the data again. */
  onInit: () => void;
}) {
  const access = useMyAccess();
  const memory = encryptionKey?.kind === Types.EncryptionKeyKind.Memory;
  const split = encryptionKey?.kind === Types.EncryptionKeyKind.Split;
  const label = encryptionKey?.name ?? name;
  return (
    <>
      <Text fz="h2">
        Failed to read data: missing encryption key {label && <b>{label}</b>}
      </Text>
      {memory &&
        encryptionKey &&
        (allows(access, "encryption_key:initialize", encryptionKey.id) ? (
          <Group>
            <InitializeEncryptionKey
              encryptionKey={encryptionKey}
              onInit={onInit}
            />
          </Group>
        ) : (
          <Text c="dimmed">
            The key is kept in Core&apos;s memory only. Initializing it again
            takes encryption_key:initialize on it, with its key material.
          </Text>
        ))}
      {split && encryptionKey && (
        <WaitingParts encryptionKey={encryptionKey} onInit={onInit} />
      )}
    </>
  );
}

/** The parts a Split key waits for ([waitingParts]), each with its
 * Initialize where the client may, and the parts the client does not
 * list, by name, their state unknown. */
function WaitingParts({
  encryptionKey,
  onInit,
}: {
  encryptionKey: Types.EncryptionKeyEntity;
  onInit: () => void;
}) {
  const access = useMyAccess();
  const { parts, pending } = useSplitKeyParts(encryptionKey);
  const waiting = waitingParts(parts);
  const unknown = parts.filter((part) => !part.listed);
  if (pending || (waiting.length === 0 && unknown.length === 0)) {
    return null;
  }
  return (
    <Stack gap="xs">
      {waiting.length > 0 && (
        <Text c="dimmed">
          The key is split across other keys. It loads once these parts are
          initialized:
        </Text>
      )}
      {waiting.map((part) => (
        <Group key={part.id} gap="md">
          <PartLink part={part} />
          {allows(access, "encryption_key:initialize", part.id) && (
            <InitializeEncryptionKey
              encryptionKey={part.listed}
              onInit={onInit}
            />
          )}
        </Group>
      ))}
      {unknown.length > 0 && (
        <Group gap="md">
          <Text c="dimmed">Parts you do not list:</Text>
          {unknown.map((part) => (
            <PartLink key={part.id} part={part} />
          ))}
        </Group>
      )}
    </Stack>
  );
}
