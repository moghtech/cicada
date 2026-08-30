import EncryptionKeySelector from "@/components/encryption-key-selector";
import EnvironmentSelector from "@/components/environment-selector";
import { useInvalidate, useUser, useWrite } from "@/lib/hooks";
import {
  Button,
  PasswordInput,
  Popover,
  Stack,
  Text,
  TextInput,
} from "@mantine/core";
import { useForm } from "@mantine/form";
import { useDisclosure } from "@mantine/hooks";
import { notifications } from "@mantine/notifications";
import { Plus } from "lucide-react";
import { useShiftKeyListener } from "mogh_ui";

export default function CreateSecret({
  environment,
}: {
  /** Lock the secret to this environment (the environment page's
   * local secrets list): the selector is fixed and disabled. */
  environment?: string;
}) {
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
      <Popover.Dropdown
        p="1rem"
        mah="calc(100vh - 300px)"
        style={{ overflowY: "auto" }}
      >
        <CreateSecretForm close={close} lockedEnvironment={environment} />
      </Popover.Dropdown>
    </Popover>
  );
}

function CreateSecretForm({
  close,
  lockedEnvironment,
}: {
  close: () => void;
  lockedEnvironment?: string;
}) {
  const inv = useInvalidate();
  const isAdmin = useUser().data?.admin ?? false;
  const { mutate: createSecret, isPending } = useWrite("CreateSecret", {
    onSuccess: () => {
      notifications.show({ message: "Created secret.", color: "green" });
      inv(["ListSecrets"]);
      close();
    },
  });
  // The inline environment create: when no existing environment is
  // picked, the form carries the new environment's config and
  // creates it right before the secret.
  const { mutateAsync: createEnvironment, isPending: creatingEnvironment } =
    useWrite("CreateEnvironment", {
      onSuccess: () => inv(["ListEnvironments"]),
    });
  const form = useForm({
    mode: "controlled",
    initialValues: {
      name: "",
      environment: lockedEnvironment ?? "",
      new_environment: "",
      encryption_key: undefined as string | undefined,
      data: "",
    },
    validate: {
      name: (name) => (name.length ? null : "Name cannot be empty"),
      // Admins with no environment picked create one inline; other
      // users must pick an existing granted environment.
      environment: (environment, values) =>
        environment || (isAdmin && values.new_environment.trim())
          ? null
          : isAdmin
            ? "Select an environment or name a new one below"
            : "Environment cannot be empty",
      new_environment: (new_environment, values) =>
        values.environment || !isAdmin || new_environment.trim()
          ? null
          : "Select an environment or name a new one",
    },
  });
  const environment = form.getValues().environment;
  return (
    <Stack
      gap="md"
      onClick={(e) => e.stopPropagation()}
      renderRoot={(props) => (
        <form
          {...props}
          onSubmit={form.onSubmit(async (values) => {
            let environment = values.environment;
            if (!environment) {
              const created = await createEnvironment({
                name: values.new_environment.trim(),
                description: "",
                encryption_key: values.encryption_key,
              });
              environment = created.id;
            }
            createSecret({
              name: values.name,
              environment,
              data: values.data,
            });
          })}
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
        label="Environment"
        description={
          !lockedEnvironment &&
          "A secret name must be unique within an environment."
        }
        selected={environment || undefined}
        onSelect={(id) => form.setFieldValue("environment", id)}
        placeholder={lockedEnvironment ? undefined : "Select environment"}
        withinPortal={false}
        disabled={!!lockedEnvironment}
        clearable={!lockedEnvironment}
        targetProps={{ variant: "default", w: "100%" }}
      />
      {!lockedEnvironment && !environment && isAdmin && (
        <>
          <Text size="sm" c="dimmed">
            No environment selected: a new one is created with the secret.
          </Text>
          <TextInput
            {...form.getInputProps("new_environment")}
            label="New Environment Name"
            placeholder="Enter environment name"
            key={form.key("new_environment")}
          />
          <EncryptionKeySelector
            label="Environment Encryption Key"
            selected={form.getValues().encryption_key}
            onSelect={(id) => form.setFieldValue("encryption_key", id)}
            withinPortal={false}
            autoSelectDefault
          />
        </>
      )}
      <PasswordInput
        {...form.getInputProps("data")}
        label="Data"
        placeholder="Enter data"
        size="sm"
        key={form.key("data")}
      />
      <Button
        leftSection={<Plus size="1rem" />}
        type="submit"
        loading={isPending || creatingEnvironment}
        disabled={!form.isValid()}
      >
        Create Secret
      </Button>
    </Stack>
  );
}
