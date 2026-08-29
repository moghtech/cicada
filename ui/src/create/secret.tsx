import EncryptionKeySelector from "@/components/encryption-key-selector";
import EnvironmentSelector from "@/components/environment-selector";
import { useInvalidate, useWrite } from "@/lib/hooks";
import {
  Button,
  PasswordInput,
  Popover,
  Stack,
  TextInput,
} from "@mantine/core";
import { useForm } from "@mantine/form";
import { useDisclosure } from "@mantine/hooks";
import { notifications } from "@mantine/notifications";
import { Plus } from "lucide-react";
import { useShiftKeyListener } from "mogh_ui";

export default function CreateSecret() {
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
          Create Secret
        </Button>
      </Popover.Target>
      <Popover.Dropdown p="lg">
        <CreateSecretForm close={close} />
      </Popover.Dropdown>
    </Popover>
  );
}

function CreateSecretForm({ close }: { close: () => void }) {
  const inv = useInvalidate();
  const { mutate, isPending } = useWrite("CreateSecret", {
    onSuccess: () => {
      notifications.show({ message: "Created secret.", color: "green" });
      inv(["ListSecrets"]);
      close();
    },
  });
  const form = useForm({
    mode: "controlled",
    initialValues: {
      name: "",
      environment: "",
      data: "",
      encryption_key: undefined as string | undefined,
    },
    validate: {
      name: (name) => (name.length ? null : "Name cannot be empty"),
      environment: (environment) =>
        environment.length ? null : "Environment cannot be empty",
    },
  });
  return (
    <Stack
      gap="md"
      onClick={(e) => e.stopPropagation()}
      mah="calc(100vh - 300px)"
      pr="8px"
      style={{ overflowY: "auto" }}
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
      <EnvironmentSelector
        {...form.getInputProps("environment")}
        label="Environment"
        description="A secret name must be unique within an environment."
        comboboxProps={{ withinPortal: false }}
        key={form.key("environment")}
      />
      <PasswordInput
        {...form.getInputProps("data")}
        label="Data"
        placeholder="Enter data"
        size="sm"
        key={form.key("data")}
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
        Create Secret
      </Button>
    </Stack>
  );
}
