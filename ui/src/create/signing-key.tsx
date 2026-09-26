import { CopyButton, useManageAuth } from "mogh_ui";
import { expiresTimestamp, type ExpiresOption } from "@/lib/expires";
import CidrWhitelistInput from "@/components/cidr-whitelist-input";
import InlineCode from "@/components/inline-code";
import { useInvalidate, useRead } from "@/lib/hooks";
import {
  publicKeyError,
  signingKeySnippet,
  type SnippetKind,
} from "@/lib/signing-key";
import { CICADA_BASE_URL } from "@/main";
import {
  Button,
  Code,
  Group,
  Popover,
  SegmentedControl,
  Select,
  Stack,
  Text,
  Textarea,
  TextInput,
} from "@mantine/core";
import { useForm } from "@mantine/form";
import { useDisclosure } from "@mantine/hooks";
import { notifications } from "@mantine/notifications";
import { CircleCheckBig, Plus } from "lucide-react";
import { useState } from "react";
import { MoghAuth } from "cicada_client";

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

/** The longest signing key name the server takes (the api key rule). */
const MAX_SIGNING_KEY_NAME_LENGTH = 200;

const EXPIRES_OPTIONS = [
  "90 days",
  "180 days",
  "1 year",
  "Never",
] as const satisfies readonly ExpiresOption[];
type ExpiresOptions = (typeof EXPIRES_OPTIONS)[number];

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
  const form = useForm<{
    name: string;
    expires: ExpiresOptions;
    cidr_whitelist: string[];
    public_key: string;
  }>({
    mode: "uncontrolled",
    initialValues: {
      name: "",
      expires: "90 days",
      cidr_whitelist: [],
      public_key: "",
    },
    validateInputOnChange: ["public_key"],
    // The server refuses an empty name, or one over 200 characters.
    validate: {
      name: (name) =>
        !name.trim().length
          ? "Name cannot be empty"
          : name.length > MAX_SIGNING_KEY_NAME_LENGTH
            ? `Name can be at most ${MAX_SIGNING_KEY_NAME_LENGTH} characters`
            : null,
      public_key: publicKeyError,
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
                public_key: public_key.trim(),
              }),
          )}
        />
      )}
    >
      <TextInput
        {...form.getInputProps("name")}
        withAsterisk
        autoFocus
        label="Name"
        placeholder="Enter name"
        key={form.key("name")}
      />
      <Select
        {...form.getInputProps("expires")}
        label="Expires"
        data={EXPIRES_OPTIONS}
        comboboxProps={{ withinPortal: false }}
        key={form.key("expires")}
      />
      <CidrWhitelistInput
        {...form.getInputProps("cidr_whitelist")}
        label="Source IP whitelist"
        description="CIDR ranges or ips requests signed with the key are accepted from. Empty allows all ips."
        key={form.key("cidr_whitelist")}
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
              openssl genpkey -algorithm X25519 -out cicada.key
            </InlineCode>
            , then <InlineCode>openssl pkey -in cicada.key -pubout</InlineCode>.
          </>
        }
        placeholder="MCowBQYDK2VuAyEA… or -----BEGIN PUBLIC KEY-----"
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
 * retrievable again), Core's public key requests are signed for,
 * and how a client uses them. */
function CreatedSigningKey({
  created,
  close,
}: {
  created: Created;
  close: () => void;
}) {
  const corePublicKey = useRead("GetCoreInfo", {}).data?.public_key;
  const [snippetKind, setSnippetKind] = useState<SnippetKind>("Environment");
  const snippet = signingKeySnippet(snippetKind, {
    address: CICADA_BASE_URL,
    privateKey: created.private_key,
    corePublicKey,
  });
  return (
    <Stack>
      <Text>
        {created.private_key
          ? "Save the private key. It cannot be retrieved again later: Core only keeps the public key."
          : "Core stored your public key. Sign requests with its private key, which stays on your machine."}
      </Text>
      {created.private_key && (
        <Group gap="sm" wrap="nowrap">
          <Text w={130} style={{ flexShrink: 0 }}>
            Private key
          </Text>
          <TextInput
            value={created.private_key}
            w="100%"
            readOnly
            aria-label="Private key"
            styles={{ input: { fontFamily: "monospace" } }}
          />
          <CopyButton content={created.private_key} label="private key" />
        </Group>
      )}
      {corePublicKey && (
        <Group gap="sm" wrap="nowrap">
          <Text w={130} style={{ flexShrink: 0 }}>
            Core public key
          </Text>
          <TextInput
            value={corePublicKey}
            w="100%"
            readOnly
            aria-label="Core public key"
            styles={{ input: { fontFamily: "monospace" } }}
          />
          <CopyButton content={corePublicKey} label="Core public key" />
        </Group>
      )}
      <Text size="sm" c="dimmed">
        Clients sign each request for Core's public key (served at{" "}
        <InlineCode>/public_key</InlineCode>): Terraform and the Rust client
        take the private key, and fetch Core's key unless it is pinned. Keep the
        clock in sync: by default Core refuses a signature timestamped more than
        a second off its own clock.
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
      <Button
        leftSection={<CircleCheckBig size="1rem" />}
        onClick={() => close()}
      >
        Done
      </Button>
    </Stack>
  );
}
