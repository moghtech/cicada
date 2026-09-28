import { TextInput } from "@mantine/core";
import { CopyText } from "mogh_ui";
import InfoRow from "@/components/info-row";
import type { EncryptionKeyKindModule } from ".";

/** Everything Cicada (another Cicada Core as the KMS) specific
 * about an External key in the frontend: the remote encryption key
 * wrapping it. The connection lives on the key provider. */
export const Cicada: EncryptionKeyKindModule = {
  description:
    "Wrapped under an encryption key of another Cicada Core (through the key provider's WrapKey / UnwrapKey api), unwrapped through the key provider automatically on startup.",
  initialValues: {
    key_id: "",
  },
  validate: {
    key_id: (key_id) =>
      key_id?.trim()
        ? null
        : "Remote encryption key is required for keys on a Cicada provider",
  },
  // The create response returns the raw key once, worth saving as a
  // disaster recovery backup in case the remote Core is ever lost.
  showCreatedKey: true,
  Fields: ({ form }) => (
    <TextInput
      {...form.getInputProps("key_id")}
      withAsterisk
      label="Remote Encryption Key"
      placeholder="The remote encryption key (id or name) wrapping the key"
      description="An encryption key on the remote Core holding the KMS flag there."
      key={form.key("key_id")}
    />
  ),
  Info: ({ encryptionKey }) =>
    encryptionKey.key_id && (
      <InfoRow label="Remote Encryption Key">
        <CopyText content={encryptionKey.key_id} />
      </InfoRow>
    ),
};
