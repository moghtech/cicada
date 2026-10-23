import InitializeEncryptionKey from "@/components/initialize-encryption-key";
import { allows, useMyAccess } from "@/lib/access";
import { Group, Text } from "@mantine/core";
import { Types } from "cicada_client";

/**
 * What a page shows in place of data it could not decrypt, its
 * encryption key not being loaded (a Memory key after a Core restart,
 * an unreachable KMS). A Memory key takes its material again here,
 * from a client holding `encryption_key:initialize` on it only (Core
 * refuses InitializeEncryptionKey to anyone else, so nobody else is
 * asked for the key material): everyone else is told what it takes.
 */
export default function MissingKeyNotice({
  encryptionKey,
  onInit,
}: {
  /** The key, when the listing names it. */
  encryptionKey: Types.EncryptionKeyEntity | undefined;
  /** After an initialization: read the data again. */
  onInit: () => void;
}) {
  const access = useMyAccess();
  const memory = encryptionKey?.kind === Types.EncryptionKeyKind.Memory;
  return (
    <>
      <Text fz="h2">
        Failed to read data: missing encryption key{" "}
        {encryptionKey && <b>{encryptionKey.name}</b>}
      </Text>
      {memory &&
        encryptionKey &&
        (allows(access, "encryption_key:initialize", encryptionKey.id) ? (
          <Group>
            <InitializeEncryptionKey
              key_id={encryptionKey.id}
              onInit={onInit}
            />
          </Group>
        ) : (
          <Text c="dimmed">
            The key is kept in Core&apos;s memory only. Initializing it again
            takes encryption_key:initialize on it, with its key material.
          </Text>
        ))}
    </>
  );
}
