import {
  CopyButton,
  PUBLIC_KEY_FINGERPRINT_DESCRIPTION,
  RevealOnce,
  credentialNameError,
  publicKeyError,
  publicKeyValue,
  useManageAuth,
} from "mogh_ui";
import CreateDraftPopover, {
  DraftFormHeader,
} from "@/components/create-draft-popover";
import { expiresTimestamp, restoredExpiresDraft } from "@/lib/expires";
import { useInvalidate } from "@/lib/hooks";
import {
  draftPublicKey,
  KEY_HINTS,
  signingKeySnippet,
  type SnippetKind,
} from "@/lib/signing-key";
import { CICADA_BASE_URL } from "@/lib/base-url";
import {
  Button,
  Code,
  Group,
  SegmentedControl,
  Stack,
  Text,
  Textarea,
} from "@mantine/core";
import { useForm } from "@mantine/form";
import { notifications } from "@mantine/notifications";
import { Plus } from "lucide-react";
import { useState } from "react";
import { MoghAuth } from "cicada_client";
import {
  CREDENTIAL_BASICS,
  CREDENTIAL_EXPIRES_OPTIONS,
  CredentialBasicsFields,
  type CredentialBasics,
} from "../credential-fields";

type SigningKeyDraft = CredentialBasics & { public_key: string };

const EMPTY_DRAFT: SigningKeyDraft = { ...CREDENTIAL_BASICS, public_key: "" };

/** Create a signing key over the auth api: a key pair whose public
 * key Core keeps, the private key signing each request. A public key
 * followed by the fingerprint of its post-quantum key
 * (`<public key>.<fingerprint>`) registers the key enrolled. Core
 * needs a recent login for it (the auth api's reauthentication prompt
 * otherwise: the login page and back), so the form keeps its draft.
 * No Shift+N: the api key form next to it has that. */
export default function CreateSigningKey() {
  return (
    <CreateDraftPopover
      label="Create Signing Key"
      width={520}
      shortcut={false}
      scroll={false}
      draftKey="create-signing-key-draft-v1"
      emptyDraft={EMPTY_DRAFT}
    >
      {(props) => <CreateSigningKeyForm {...props} />}
    </CreateDraftPopover>
  );
}

/** What the form shows once the key exists. */
interface Created {
  /** Only when Core generated the pair: shown this once. */
  private_key?: string;
}

function CreateSigningKeyForm({
  close,
  draft,
  setDraft,
}: {
  close: () => void;
  draft: SigningKeyDraft;
  setDraft: (draft: SigningKeyDraft) => void;
}) {
  const inv = useInvalidate();
  const [created, setCreated] = useState<Created | null>(null);
  // A generated private key lives on in `created` for the display
  // only: useManageAuth forgets a settled request, so the mutation
  // (and the query client's cache) let go of it at once.
  const { mutate, isPending } = useManageAuth("CreateSigningKey", {
    onSuccess: (response: MoghAuth.Types.CreateSigningKeyResponse) => {
      notifications.show({
        message: "Created signing key.",
        color: "green",
      });
      inv(["ListSigningKeys"], ["GetCounts"]);
      setDraft(EMPTY_DRAFT);
      setCreated({ private_key: response.private_key || undefined });
    },
  });
  const form = useForm<SigningKeyDraft>({
    mode: "uncontrolled",
    // The draft keeps the public key once it is one (`draftPublicKey`):
    // a private key pasted in its place never reaches localStorage.
    initialValues: {
      ...restoredExpiresDraft(EMPTY_DRAFT, draft, CREDENTIAL_EXPIRES_OPTIONS),
      public_key: draftPublicKey(draft.public_key, KEY_HINTS.signingKey),
    },
    validateInputOnChange: ["public_key"],
    validate: {
      // The form passes its values second, where the name rule takes
      // its options.
      name: (name: string) => credentialNameError(name),
      public_key: (public_key: string) =>
        publicKeyError(public_key, KEY_HINTS.signingKey),
    },
    onValuesChange: (values) =>
      setDraft({
        ...values,
        public_key: draftPublicKey(values.public_key, KEY_HINTS.signingKey),
      }),
  });
  const clear = () => {
    form.setValues(EMPTY_DRAFT);
    form.resetDirty(EMPTY_DRAFT);
    setDraft(EMPTY_DRAFT);
  };

  if (created) {
    return <CreatedSigningKey created={created} close={close} />;
  }

  return (
    <Stack
      gap="md"
      onClick={(e) => e.stopPropagation()}
      renderRoot={(props) => (
        <form
          {...props}
          onSubmit={form.onSubmit(
            ({ name, expires, cidr_whitelist, public_key }) =>
              mutate({
                name,
                expires: expiresTimestamp(expires),
                cidr_whitelist,
                public_key: publicKeyValue(public_key),
              }),
          )}
        />
      )}
    >
      <DraftFormHeader title="New Signing Key" onClear={clear} />
      <CredentialBasicsFields
        form={form}
        cidrDescription="CIDR ranges or ips requests signed with the key are accepted from. Empty allows all ips."
      />
      <Textarea
        {...form.getInputProps("public_key")}
        label="Public key"
        description={`${PUBLIC_KEY_FINGERPRINT_DESCRIPTION} Empty: Core generates the pair and shows the private key once.`}
        placeholder="MCowBQYDK2VwAyEA…(.<fingerprint>) or -----BEGIN PUBLIC KEY-----"
        autosize
        minRows={2}
        maxRows={5}
        styles={{ input: { fontFamily: "monospace" } }}
        key={form.key("public_key")}
      />
      <Button
        leftSection={<Plus size="1rem" />}
        type="submit"
        loading={isPending}
        disabled={!form.isValid()}
      >
        Create Signing Key
      </Button>
    </Stack>
  );
}

/** The new key: the private key when Core generated it (never
 * retrievable again), and how a client uses it. */
function CreatedSigningKey({
  created,
  close,
}: {
  created: Created;
  close: () => void;
}) {
  const [snippetKind, setSnippetKind] = useState<SnippetKind>("Environment");
  const snippet = signingKeySnippet(snippetKind, {
    address: CICADA_BASE_URL,
    privateKey: created.private_key,
  });
  return (
    <RevealOnce
      confirmSaved
      message={
        created.private_key
          ? "Save the private key. It cannot be retrieved again later: Core only keeps the public key."
          : "Core stored your public key. Sign requests with its private key, which stays on your machine."
      }
      values={
        created.private_key
          ? [
              {
                label: "Private key",
                value: created.private_key,
                monospace: true,
              },
            ]
          : []
      }
      onDone={close}
    >
      <Text size="sm" c="dimmed">
        Clients sign each request with the private key and the post-quantum key
        derived from it, which are never sent. Once the key is enrolled (by its
        first request signed with both keys, or at once when registered with its
        fingerprint), Core refuses its requests signed with the Ed25519 key
        alone. A request is signed for the address the client reaches Core at,
        which has to be Core&apos;s host or one of its extra_hosts.
      </Text>
      <Group justify="space-between">
        <SegmentedControl
          size="xs"
          value={snippetKind}
          onChange={(kind) => setSnippetKind(kind as SnippetKind)}
          data={["Environment", "Terraform"] satisfies SnippetKind[]}
        />
        <CopyButton content={snippet} label="snippet" />
      </Group>
      {/* Unwrapped (scrolling): a wrapped key would read as two. */}
      <Code
        block
        data-testid="signing-key-snippet"
        style={{ overflowX: "auto" }}
      >
        {snippet}
      </Code>
    </RevealOnce>
  );
}
