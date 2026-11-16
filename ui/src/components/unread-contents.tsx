import MissingKeyNotice from "@/components/missing-key-notice";
import type { DecryptedContents } from "@/lib/decrypted-contents";
import { requestErrorMessage } from "@/lib/hooks";
import { Alert, Center, Loader, Text } from "@mantine/core";

/**
 * What a page shows in place of decrypted contents it does not have
 * ([useDecryptedContents]): a loader, the key's state while it awaits
 * initialization (by the record's name where the client does not list
 * keys), or the read's failure, never an empty editor. Nothing for
 * contents `ready` or `hidden`: each page words its own.
 */
export default function UnreadContents({
  contents,
}: {
  contents: DecryptedContents;
}) {
  switch (contents.state) {
    case "loading":
      return (
        <Center>
          <Loader />
        </Center>
      );
    case "keyMissing":
      return (
        <MissingKeyNotice
          encryptionKey={contents.key.listed}
          name={contents.key.name}
          onInit={contents.reload}
        />
      );
    case "error":
      return (
        <Alert color="red" title="Failed to read data">
          <Text style={{ whiteSpace: "pre-wrap" }}>
            {requestErrorMessage(contents.error, "The read failed.")}
          </Text>
        </Alert>
      );
    default:
      return null;
  }
}
