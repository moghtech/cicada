import RevealOnce from "@/components/reveal-once";
import { CopyButton, useManageAuth } from "mogh_ui";
import { expiresTimestamp } from "@/lib/expires";
import InlineCode from "@/components/inline-code";
import { useInvalidate } from "@/lib/hooks";
import {
  publicKeyError,
  publicKeyValue,
  signingKeySnippet,
  type SnippetKind,
} from "@/lib/signing-key";
import { CICADA_BASE_URL } from "@/lib/base-url";
import {
  Button,
  Code,
  Group,
  Popover,
  SegmentedControl,
  Stack,
  Text,
  Textarea,
} from "@mantine/core";
import { useForm } from "@mantine/form";
import { useDisclosure } from "@mantine/hooks";
import { notifications } from "@mantine/notifications";
import { Plus } from "lucide-react";
import { useState } from "react";
import { MoghAuth } from "cicada_client";
import {
  CREDENTIAL_BASICS,
  CredentialBasicsFields,
  credentialNameError,
  type CredentialBasics,
} from "./credential-fields";

/** Create a signing key over the auth api: a key pair whose public
 * key Core keeps, the private key signing each request. Core needs a
 * recent login for it (the auth api's reauthentication prompt
 * otherwise). No Shift+N: the api key form next to it has that. */
export default function CreateSigningKey() {
  const [opened, { close, toggle }] = useDisclosure(false);
  return (
    <Popover
      opened={opened}
      position="bottom-start"
      offset={16}
      width="520"
      onChange={toggle}
      trapFocus
    >
      <Popover.Target>
        <Button onClick={toggle} leftSection={<Plus size="1rem" />}>
          Create Signing Key
        </Button>
      </Popover.Target>
      <Popover.Dropdown p="1rem" mah="calc(100vh - 300px)" mih={0}>
        <CreateSigningKeyForm close={close} />
      </Popover.Dropdown>
    </Popover>
  );
}

/** What the form shows once the key exists. */
interface Created {
  /** Only when Core generated the pair: shown this once. */
  private_key?: string;
}

function CreateSigningKeyForm({ close }: { close: () => void }) {
  const inv = useInvalidate();
  const [created, setCreated] = useState<Created | null>(null);
  const { mutate, isPending } = useManageAuth("CreateSigningKey", {
    onSuccess: (response: MoghAuth.Types.CreateSigningKeyResponse) => {
      notifications.show({
        message: "Created signing key.",
        color: "green",
      });
      inv(["ListSigningKeys"], ["GetCounts"]);
      setCreated({ private_key: response.private_key || undefined });
    },
  });
  const form = useForm<CredentialBasics & { public_key: string }>({
    mode: "uncontrolled",
    initialValues: { ...CREDENTIAL_BASICS, public_key: "" },
    validateInputOnChange: ["public_key"],
    validate: {
      name: credentialNameError,
      public_key: (public_key: string) => publicKeyError(public_key),
    },
  });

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
      <CredentialBasicsFields
        form={form}
        cidrDescription="CIDR ranges or ips requests signed with the key are accepted from. Empty allows all ips."
      />
      <Textarea
        {...form.getInputProps("public_key")}
        label="Public key"
        description={
          <>
            Leave empty to have Core generate the key pair (the private key is
            shown once). Or keep the private key on your machine and paste the
            public key of a pair you generated:{" "}
            <InlineCode>
              openssl genpkey -algorithm ed25519 -out cicada.key
            </InlineCode>
            , then <InlineCode>openssl pkey -in cicada.key -pubout</InlineCode>.
          </>
        }
        placeholder="MCowBQYDK2VwAyEA… or -----BEGIN PUBLIC KEY-----"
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
        Clients sign each request with the private key to authenticate. The
        private key itself is never transmitted directly. A request is signed
        for the address the client reaches Core at, which has to be Core&apos;s
        host or one of its extra_hosts.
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
