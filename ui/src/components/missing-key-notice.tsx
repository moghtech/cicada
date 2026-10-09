import InitializeEncryptionKey from "@/components/initialize-encryption-key";
import { useUser } from "@/lib/hooks";
import { Group, Text } from "@mantine/core";
import { Types } from "cicada_client";

/**
 * What a page shows in place of data it could not decrypt, its
 * encryption key not being loaded (a Memory key after a Core restart,
 * an unreachable KMS). A Memory key takes its material again here, from
 * an admin only (Core refuses InitializeEncryptionKey to anyone else,
 * so nobody else is asked for the key material): everyone else is told
 * an admin has to.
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
  const isAdmin = useUser().data?.admin ?? false;
  const memory = encryptionKey?.kind === Types.EncryptionKeyKind.Memory;
  return (
    <>
      <Text fz="h2">
        Failed to read data: missing encryption key{" "}
        {encryptionKey && <b>{encryptionKey.name}</b>}
      </Text>
      {memory &&
        encryptionKey &&
        (isAdmin ? (
          <Group>
            <InitializeEncryptionKey
              key_id={encryptionKey.id}
              onInit={onInit}
            />
          </Group>
        ) : (
          <Text c="dimmed">
            The key is kept in Core&apos;s memory only: an admin has to
            initialize it again with its key material.
          </Text>
        ))}
    </>
  );
}
