import ResourceSelector from "@/components/resource-selector";
import { validateEnvironmentName } from "@/lib/environment";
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

/**
 * Core's secret name rule: what an env file can carry (trimmed, not
 * empty, no `=` or line breaks, not starting with `#`, `export ` or a
 * byte order mark), and no `:`, which every interpolation mode reads
 * as the start of the missing value behaviour (`[[NAME:-default]]`).
 * Returns the error message to show, or null when the name is valid.
 */
export function validateSecretName(name: string): string | null {
  const trimmed = name.trim();
  if (!trimmed) return "Name cannot be empty";
  if (trimmed.includes("=")) return "Name cannot contain '='";
  if (/[\r\n]/.test(trimmed)) return "Name cannot contain line breaks";
  // Unlike Core's, JS whitespace includes the byte order mark: one
  // among the leading whitespace is where Core's name would start.
  const leading = name.slice(0, name.length - name.trimStart().length);
  if (
    trimmed.startsWith("#") ||
    trimmed.startsWith("export ") ||
    leading.includes("\uFEFF")
  ) {
    return "Name cannot start with '#', 'export ' or a byte order mark";
  }
  if (trimmed.includes(":")) {
    return "Name cannot contain ':' (it separates the name from the missing value behaviour in templates)";
  }
  return null;
}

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
      name: validateSecretName,
      // Admins with no environment picked create one inline; other
      // users must pick an existing granted environment.
      environment: (environment, values) =>
        environment || (isAdmin && values.new_environment.trim())
          ? null
          : isAdmin
            ? "Select an environment or name a new one below"
            : "Environment cannot be empty",
      new_environment: (new_environment, values) =>
        values.environment || !isAdmin
          ? null
          : new_environment.trim()
            ? // The environment's own name rule (a root: one path
              // segment).
              validateEnvironmentName(new_environment)
            : "Select an environment or name a new one",
    },
    // Show the name rules' messages as they are typed: the disabled
    // submit button never lets `onSubmit` validate.
    validateInputOnChange: ["name", "new_environment"],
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
              try {
                const created = await createEnvironment({
                  name: values.new_environment.trim(),
                  description: "",
                  encryption_key: values.encryption_key,
                });
                environment = created.id;
                // A retry after a failed secret create reuses it
                // (creating it again would be a 409).
                form.setFieldValue("environment", created.id);
              } catch {
                // useWrite has shown the error; no environment, no
                // secret.
                return;
              }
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
      {!lockedEnvironment && (
        <ResourceSelector
          type="Environment"
          label="Environment"
          description="A secret name must be unique within an environment."
          selected={environment || undefined}
          onSelect={(id) => form.setFieldValue("environment", id)}
          placeholder={lockedEnvironment ? undefined : "Select environment"}
          withinPortal={false}
          clearable
          targetProps={{ variant: "default", w: "100%" }}
        />
      )}
      {!lockedEnvironment && !environment && isAdmin && (
        <>
          <Text size="sm" c="dimmed">
            No environment selected: a new one is created with the secret.
          </Text>
          <TextInput
            {...form.getInputProps("new_environment")}
            label="New Environment Name"
            description="A root environment: move it under a parent from its page."
            placeholder="Enter environment name"
            key={form.key("new_environment")}
          />
          <ResourceSelector
            type="EncryptionKey"
            label="Environment Encryption Key"
            selected={form.getValues().encryption_key}
            onSelect={(id) => form.setFieldValue("encryption_key", id)}
            withinPortal={false}
            autoSelect="default"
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
