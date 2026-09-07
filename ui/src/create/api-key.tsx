import { CopyButton, useManageAuth, useShiftKeyListener } from "mogh_ui";
import CidrWhitelistInput from "@/components/cidr-whitelist-input";
import { useInvalidate } from "@/lib/hooks";
import {
  Button,
  Group,
  Popover,
  Select,
  Stack,
  Text,
  TextInput,
} from "@mantine/core";
import { useForm } from "@mantine/form";
import { useDisclosure } from "@mantine/hooks";
import { notifications } from "@mantine/notifications";
import { CircleCheckBig, Plus } from "lucide-react";
import { useState } from "react";
import { MoghAuth } from "cicada_client";

export default function CreateApiKey() {
  const [opened, { open, close, toggle }] = useDisclosure(false);
  useShiftKeyListener("N", () => open());
  return (
    <Popover
      opened={opened}
      position="bottom-start"
      offset={16}
      width="450"
      onChange={toggle}
      trapFocus
    >
      <Popover.Target>
        <Button onClick={toggle} leftSection={<Plus size="1rem" />}>
          Create Api Key
        </Button>
      </Popover.Target>
      <Popover.Dropdown p="1rem" mah="calc(100vh - 300px)">
        <CreateApiKeyForm close={close} />
      </Popover.Dropdown>
    </Popover>
  );
}

const EXPIRES_OPTIONS = ["90 days", "180 days", "1 year", "Never"] as const;
type ExpiresOptions = (typeof EXPIRES_OPTIONS)[number];
const ONE_DAY_MS = 1000 * 60 * 60 * 24;

function expiresTimestamp(option: ExpiresOptions): number {
  const now = Date.now();
  switch (option) {
    case "90 days":
      return now + ONE_DAY_MS * 90;
    case "180 days":
      return now + ONE_DAY_MS * 180;
    case "1 year":
      return now + ONE_DAY_MS * 365;
    case "Never":
      return 0;
  }
}

function CreateApiKeyForm({ close }: { close: () => void }) {
  const inv = useInvalidate();
  const [created, setCreated] =
    useState<MoghAuth.Types.CreateApiKeyResponse | null>(null);
  const { mutate, isPending } = useManageAuth("CreateApiKey", {
    onSuccess: (response) => {
      notifications.show({
        message: "Created api key.",
        color: "green",
      });
      inv(["ListApiKeys"]);
      setCreated(response);
    },
  });
  const form = useForm<{
    name: string;
    expires: ExpiresOptions;
    cidr_whitelist: string[];
  }>({
    mode: "uncontrolled",
    initialValues: {
      name: "",
      expires: "90 days",
      cidr_whitelist: [],
    },
    validate: {
      name: (name) => (name.length ? null : "Name cannot be empty"),
    },
  });

  if (created) {
    return (
      <Stack>
        <Text>
          Save the api key and secret. The secret cannot be retrieved again
          later.
        </Text>
        <Group gap="sm" wrap="nowrap">
          <Text w="100">Key</Text>
          <TextInput value={created.key} w="100%" contentEditable={false} />
          <CopyButton content={created.key} />
        </Group>
        <Group gap="sm" wrap="nowrap">
          <Text w="100">Secret</Text>
          <TextInput value={created.secret} w="100%" contentEditable={false} />
          <CopyButton content={created.secret} />
        </Group>
        <Button
          leftSection={<CircleCheckBig size="1rem" />}
          onClick={() => close()}
        >
          Done
        </Button>
      </Stack>
    );
  }

  return (
    <Stack
      gap="md"
      onClick={(e) => e.stopPropagation()}
      renderRoot={(props) => (
        <form
          {...props}
          onSubmit={form.onSubmit(({ name, expires, cidr_whitelist }) =>
            mutate({
              name,
              expires: expiresTimestamp(expires),
              cidr_whitelist,
            }),
          )}
        />
      )}
    >
      <TextInput
        {...form.getInputProps("name")}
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
        description="CIDR ranges or ips the key is accepted from. Empty allows all ips."
        key={form.key("cidr_whitelist")}
      />
      <Button
        leftSection={<Plus size="1rem" />}
        type="submit"
        loading={isPending}
        disabled={!form.isValid()}
      >
        Create Api Key
      </Button>
    </Stack>
  );
}
