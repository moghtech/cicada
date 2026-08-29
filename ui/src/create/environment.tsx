import EncryptionKeySelector from "@/components/encryption-key-selector";
import { useInvalidate, useWrite } from "@/lib/hooks";
import { Button, Popover, Stack, TextInput } from "@mantine/core";
import { useForm } from "@mantine/form";
import { useDisclosure } from "@mantine/hooks";
import { notifications } from "@mantine/notifications";
import { Plus } from "lucide-react";
import { useShiftKeyListener } from "mogh_ui";

export default function CreateEnvironment() {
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
        <Button leftSection={<Plus size="1rem" />} onClick={toggle}>
          Create Environment
        </Button>
      </Popover.Target>
      <Popover.Dropdown
        p="1rem"
        mah="calc(100vh - 300px)"
        style={{ overflowY: "auto" }}
      >
        <CreateEnvironmentForm close={close} />
      </Popover.Dropdown>
    </Popover>
  );
}

function CreateEnvironmentForm({ close }: { close: () => void }) {
  const inv = useInvalidate();
  const { mutate, isPending } = useWrite("CreateEnvironment", {
    onSuccess: () => {
      notifications.show({ message: "Created environment.", color: "green" });
      inv(["ListEnvironments"]);
      close();
    },
  });
  const form = useForm({
    mode: "controlled",
    initialValues: {
      name: "",
      description: "",
      encryption_key: undefined as string | undefined,
    },
    validate: {
      name: (name) => (name.length ? null : "Name cannot be empty"),
    },
  });
  return (
    <Stack
      gap="md"
      onClick={(e) => e.stopPropagation()}
      renderRoot={(props) => (
        <form {...props} onSubmit={form.onSubmit((form) => mutate(form))} />
      )}
    >
      <TextInput
        {...form.getInputProps("name")}
        autoFocus
        label="Name"
        placeholder="Enter name"
        description="Interpolation and the Vault API address environments by name."
        key={form.key("name")}
      />
      <TextInput
        {...form.getInputProps("description")}
        label="Description"
        placeholder="Enter description"
        key={form.key("description")}
      />
      <EncryptionKeySelector
        label="Encryption Key"
        selected={form.getValues().encryption_key}
        onSelect={(id) => form.setFieldValue("encryption_key", id)}
        withinPortal={false}
        autoSelectDefault
      />
      <Button
        leftSection={<Plus size="1rem" />}
        type="submit"
        loading={isPending}
        disabled={!form.isValid()}
      >
        Create Environment
      </Button>
    </Stack>
  );
}
