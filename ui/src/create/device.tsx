import { useShiftKeyListener } from "mogh_ui";
import { useInvalidate, useWrite } from "@/lib/hooks";
import { Button, Popover, Select, Stack, TextInput } from "@mantine/core";
import { useForm } from "@mantine/form";
import { useDisclosure } from "@mantine/hooks";
import { notifications } from "@mantine/notifications";
import { Plus } from "lucide-react";
import GroupMultiSelector from "@/components/group-multi-selector";
import CidrWhitelistInput from "@/components/cidr-whitelist-input";
import { keyMaxAgeOptions } from "@/components/key-max-age-selector";
import { publicKeyValue, requiredPublicKeyError } from "@/lib/signing-key";

export default function CreateDevice() {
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
          Create Device
        </Button>
      </Popover.Target>
      <Popover.Dropdown
        p="1rem"
        mah="calc(100vh - 300px)"
        style={{ overflowY: "auto" }}
      >
        <CreateDeviceForm close={close} />
      </Popover.Dropdown>
    </Popover>
  );
}

function CreateDeviceForm({ close }: { close: () => void }) {
  const inv = useInvalidate();
  const { mutate, isPending } = useWrite("CreateDevice", {
    onSuccess: ({}) => {
      notifications.show({
        message: "Created device.",
        color: "green",
      });
      inv(["ListDevices"], ["ListGroups"]);
      close();
    },
  });
  const form = useForm<{
    name: string;
    enabled: boolean;
    groups: string[];
    cidr_whitelist: string[];
    public_key: string;
    /** Seconds, as the select's string value. */
    key_max_age_secs: string;
  }>({
    mode: "uncontrolled",
    initialValues: {
      name: "",
      enabled: true,
      groups: [],
      cidr_whitelist: [],
      public_key: "",
      key_max_age_secs: "0",
    },
    validate: {
      name: (name) => (name.length ? null : "Name cannot be empty"),
      public_key: (public_key: string) =>
        requiredPublicKeyError(public_key, "device"),
    },
  });

  return (
    <Stack
      gap="md"
      onClick={(e) => e.stopPropagation()}
      renderRoot={(props) => (
        <form
          {...props}
          onSubmit={form.onSubmit(({ public_key, key_max_age_secs, ...form }) =>
            mutate({
              ...form,
              public_keys: [publicKeyValue(public_key)],
              key_max_age_secs: Number(key_max_age_secs),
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
      <TextInput
        {...form.getInputProps("public_key")}
        label="Public Key"
        description="More keys can be added on the device page."
        placeholder="Enter key"
        key={form.key("public_key")}
      />
      <Select
        {...form.getInputProps("key_max_age_secs")}
        label="Key max age"
        description="How long each key authenticates after it was added. The Periphery rotates its key before then."
        data={keyMaxAgeOptions()}
        allowDeselect={false}
        comboboxProps={{ withinPortal: false }}
        key={form.key("key_max_age_secs")}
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
        description="CIDR ranges or ips device may connect from. Empty allows all ips."
        key={form.key("cidr_whitelist")}
      />
      <Button
        leftSection={<Plus size="1rem" />}
        type="submit"
        loading={isPending}
        disabled={!form.isValid()}
      >
        Create Device
      </Button>
    </Stack>
  );
}
