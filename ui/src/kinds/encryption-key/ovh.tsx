import { TextInput } from "@mantine/core";
import { Types } from "cicada_client";
import { CopyText } from "mogh_ui";
import { InfoRow } from "@/components/info-row";
import type { EncryptionKeyKindModule } from ".";

/** Everything OVHcloud KMS specific about a key in the frontend:
 * the service key wrapping it. The KMS connection lives on the
 * key provider. */
export const OvhKms: EncryptionKeyKindModule = {
  description:
    "Generated and wrapped by an OVHcloud KMS service key, unwrapped through the key provider automatically on startup.",
  providerKind: Types.KeyProviderKind.OvhKms,
  initialValues: {
    key_id: "",
  },
  validate: {
    key_id: (key_id) =>
      key_id?.trim() ? null : "Service key ID is required for OvhKms keys",
  },
  // The create response returns the raw key once, worth saving as a
  // disaster recovery backup in case KMS access is ever lost.
  showCreatedKey: true,
  // The key is generated inside the KMS (datakey flow), so a
  // pre-existing key cannot be used.
  hideKeyInput: true,
  initializable: true,
  Fields: ({ form }) => (
    <TextInput
      {...form.getInputProps("key_id")}
      withAsterisk
      label="Service Key ID"
      placeholder="The service key id (UUID) wrapping the key"
      description="A symmetric (AES 256) service key with the wrapKey / unwrapKey operations."
      key={form.key("key_id")}
    />
  ),
  Info: ({ encryptionKey }) =>
    encryptionKey.key_id && (
      <InfoRow label="Service Key ID">
        <CopyText content={encryptionKey.key_id} />
      </InfoRow>
    ),
};
