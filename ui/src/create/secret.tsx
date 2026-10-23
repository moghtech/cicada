import { CreatePopover } from "@/components/create-draft-popover";
import ResourceSelector from "@/components/resource-selector";
import SecretTextarea from "@/components/secret-textarea";
import { useInvalidate, useWrite } from "@/lib/hooks";
import { holds, useMyAccess } from "@/lib/access";
import { Button, Stack, Text, TextInput } from "@mantine/core";
import { useForm } from "@mantine/form";
import { notifications } from "@mantine/notifications";
import { Plus } from "lucide-react";
import { validateEnvironmentName, validateSecretName } from "@/lib/names";
import { has } from "@/lib/capabilities";
import { Types } from "cicada_client";

export default function CreateSecret({
  environment,
}: {
  /** Lock the secret to this environment (the environment page's
   * local secrets list): the selector is fixed and disabled. */
  environment?: string;
}) {
  return (
    <CreatePopover label="Create Secret" width={400}>
      {(close) => (
        <CreateSecretForm close={close} lockedEnvironment={environment} />
      )}
    </CreatePopover>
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
  // Naming a new environment inline creates it: that takes
  // `environment:create` (global).
  const canCreateEnvironment = holds(useMyAccess(), "environment:create");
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
      // A client creating environments may create one inline when
      // none is picked; the others must pick an existing granted
      // environment.
      environment: (environment, values) =>
        environment || (canCreateEnvironment && values.new_environment.trim())
          ? null
          : canCreateEnvironment
            ? "Select an environment or name a new one below"
            : "Environment cannot be empty",
      new_environment: (new_environment, values) =>
        values.environment || !canCreateEnvironment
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
          // Only where the client may create secrets.
          filter={(option) =>
            has(option as Types.EnvironmentRecord, "secret:create")
          }
          placeholder={lockedEnvironment ? undefined : "Select environment"}
          withinPortal={false}
          clearable
          targetProps={{ variant: "default", w: "100%" }}
        />
      )}
      {!lockedEnvironment && !environment && canCreateEnvironment && (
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
      {/* Multi-line: a PEM or pretty JSON keeps its line breaks, and
          the value is stored and served byte for byte. */}
      <SecretTextarea
        {...form.getInputProps("data")}
        label="Data"
        placeholder="Enter data"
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
