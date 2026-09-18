import CidrWhitelistInput from "@/components/cidr-whitelist-input";
import { expiresTimestamp, type ExpiresOption } from "@/lib/expires";
import { CopyButton, useShiftKeyListener } from "mogh_ui";
import { useInvalidate, useWrite } from "@/lib/hooks";
import {
  Button,
  Flex,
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
import GroupMultiSelector from "@/components/group-multi-selector";
import { keyMaxAgeOptions } from "@/components/key-max-age-selector";

export default function CreateOnboardingKey() {
  const [opened, { open, close, toggle }] = useDisclosure(false);
  useShiftKeyListener("N", () => open());
  return (
    <Popover
      opened={opened}
      position="bottom-start"
      offset={16}
      width="500"
      onChange={toggle}
      trapFocus
    >
      <Popover.Target>
        <Button onClick={toggle} leftSection={<Plus size="1rem" />}>
          Create Onboarding Key
        </Button>
      </Popover.Target>
      <Popover.Dropdown
        p="1rem"
        mah="calc(100vh - 300px)"
        style={{ overflowY: "auto" }}
      >
        <CreateOnboardingKeyForm close={close} />
      </Popover.Dropdown>
    </Popover>
  );
}

const EXPIRES_OPTIONS = [
  "1 day",
  "7 days",
  "30 days",
  "Never",
] as const satisfies readonly ExpiresOption[];
type ExpiresOptions = (typeof EXPIRES_OPTIONS)[number];
function CreateOnboardingKeyForm({ close }: { close: () => void }) {
  const inv = useInvalidate();
  const [createdPrivateKey, setCreatedPrivateKey] = useState<string | null>(
    null,
  );
  const { mutate, isPending } = useWrite("CreateOnboardingKey", {
    onSuccess: ({ private_key }) => {
      notifications.show({
        message: "Created onboarding key.",
        color: "green",
      });
      inv(["ListOnboardingKeys"]);
      if (private_key) {
        setCreatedPrivateKey(private_key);
      } else {
        close();
      }
    },
  });
  const form = useForm<{
    name: string;
    expires: ExpiresOptions;
    /** Seconds, as the select's string value. */
    device_key_max_age_secs: string;
    groups: string[];
    cidr_whitelist: string[];
    private_key: string;
  }>({
    mode: "uncontrolled",
    initialValues: {
      name: "",
      expires: "1 day",
      device_key_max_age_secs: "0",
      groups: [],
      cidr_whitelist: [],
      private_key: "",
    },
    validate: {
      name: (name) => (name.length ? null : "Name cannot be empty"),
      private_key: (private_key: string) =>
        !private_key.length || private_key.length === 32
          ? null
          : "Private key should be 32 characters",
    },
  });

  if (createdPrivateKey) {
    return (
      <Flex direction="column" gap="1rem">
        <Text>
          Save the onboarding key. It cannot be retrieved again later.
        </Text>
        <Flex gap="md" align="center" w="100%">
          <TextInput
            value={createdPrivateKey}
            w="100%"
            contentEditable={false}
          />
          <CopyButton content={createdPrivateKey} />
        </Flex>
        <Button
          leftSection={<CircleCheckBig size="1rem" />}
          onClick={() => close()}
        >
          Done
        </Button>
      </Flex>
    );
  }

  return (
    <Stack
      gap="md"
      onClick={(e) => e.stopPropagation()}
      renderRoot={(props) => (
        <form
          {...props}
          onSubmit={form.onSubmit((form) =>
            mutate({
              ...form,
              expires: expiresTimestamp(form.expires),
              device_key_max_age_secs: Number(form.device_key_max_age_secs),
              enabled: true,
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
      <Select
        {...form.getInputProps("device_key_max_age_secs")}
        label="Device key max age"
        description="Devices onboarded with this key get this key max age."
        data={keyMaxAgeOptions()}
        allowDeselect={false}
        comboboxProps={{ withinPortal: false }}
        key={form.key("device_key_max_age_secs")}
      />
      <GroupMultiSelector
        {...form.getInputProps("groups")}
        label="Groups"
        comboboxProps={{ withinPortal: false }}
        key={form.key("groups")}
      />
      <CidrWhitelistInput
        {...form.getInputProps("cidr_whitelist")}
        label="Source IP whitelist"
        description="CIDR ranges or ips the key may onboard devices from; onboarded devices inherit it unless they declare their own. Empty allows all ips."
        key={form.key("cidr_whitelist")}
      />
      <TextInput
        {...form.getInputProps("private_key")}
        label="Pre-existing Key (Optional)"
        placeholder="Enter key"
        key={form.key("private_key")}
      />
      <Button
        leftSection={<Plus size="1rem" />}
        type="submit"
        loading={isPending}
        disabled={!form.isValid()}
      >
        Create Onboarding Key
      </Button>
    </Stack>
  );
}
