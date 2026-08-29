import { useShiftKeyListener } from "mogh_ui";
import { useInvalidate, useWrite } from "@/lib/hooks";
import { Button, Popover, Stack, TextInput } from "@mantine/core";
import { useForm } from "@mantine/form";
import { useDisclosure } from "@mantine/hooks";
import { notifications } from "@mantine/notifications";
import { Plus } from "lucide-react";
import GroupMultiSelector from "@/components/group-multi-selector";

export default function CreateDevice() {
  const [opened, { open, close, toggle }] = useDisclosure(false);
  useShiftKeyListener("N", () => open());
  return (
    <Popover
      opened={opened}
      position="bottom-start"
      offset={16}
      width="400"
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
      inv(["ListDevices"]);
      close();
    },
  });
  const form = useForm({
    mode: "uncontrolled",
    initialValues: {
      name: "",
      public_key: "",
      enabled: true,
      groups: [] as string[],
    },
    validate: {
      name: (name) => (name.length ? null : "Name cannot be empty"),
      public_key: (public_key: string) =>
        public_key.length === 60
          ? null
          : "Public key should be 60 characters",
    },
  });

  return (
    <Stack
      gap="md"
      onClick={(e) => e.stopPropagation()}
      renderRoot={(props) => (
        <form
          {...props}
          onSubmit={form.onSubmit((form) => mutate(form))}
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
        placeholder="Enter key"
        key={form.key("public_key")}
      />
      <GroupMultiSelector
        {...form.getInputProps("groups")}
        label="Groups"
        comboboxProps={{ withinPortal: false }}
        key={form.key("groups")}
      />
      {/* <Group justify="end">
        <EnableSwitch
          {...form.getInputProps("enabled", { type: "checkbox" })}
          label="Enabled"
          key={form.key("enabled")}
          mt="md"
          onKeyDown={(e) => {
            e.stopPropagation();
            if (e.key === "Enter") {
              e.preventDefault();
              form.setFieldValue("enabled", !form.values.enabled);
            }
          }}
        />
      </Group> */}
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
