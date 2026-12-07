import { CreatePopover } from "@/components/create-draft-popover";
import InlineCode from "@/components/inline-code";
import ResourceSelector from "@/components/resource-selector";
import { mayCreateUnder } from "@/lib/environment";
import { validateEnvironmentName } from "@/lib/names";
import {
  useImpliedGroupAccess,
  useInvalidate,
  useRead,
  useWrite,
} from "@/lib/hooks";
import { Button, Stack, TextInput } from "@mantine/core";
import { useForm } from "@mantine/form";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import { Plus } from "lucide-react";

export default function CreateEnvironment({
  parent,
  disableKeyboardShortcut,
}: {
  /** Lock the new environment under this parent (the environment
   * page's children section, which offers the create only where the
   * client may nest it): the selector is fixed and hidden. */
  parent?: string;
  /** Skip the Shift+N shortcut, on a page where another create
   * button holds it. */
  disableKeyboardShortcut?: boolean;
}) {
  return (
    <CreatePopover
      label="Create Environment"
      width={400}
      shortcut={!disableKeyboardShortcut}
    >
      {(close) => <CreateEnvironmentForm close={close} lockedParent={parent} />}
    </CreatePopover>
  );
}

function CreateEnvironmentForm({
  close,
  lockedParent,
}: {
  close: () => void;
  lockedParent?: string;
}) {
  const inv = useInvalidate();
  // While implied group access is on, a group named like the new
  // path reads the child: nesting it takes what that group gets there
  // on the parent too ([mayCreateUnder]).
  const implied = useImpliedGroupAccess();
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
      parent: lockedParent as string | undefined,
      description: "",
      encryption_key: undefined as string | undefined,
    },
    validate: {
      name: validateEnvironmentName,
    },
    // Show the name rule's message as it is typed: the disabled
    // submit button never lets `onSubmit` validate.
    validateInputOnChange: ["name"],
  });
  const { name, parent } = form.getValues();
  // The parent's path, to preview where the environment lives.
  const parentRecord = useRead(
    "GetEnvironment",
    { environment: parent ?? "" },
    { enabled: !!parent },
  ).data;
  const parentPath = parent
    ? (parentRecord?.path ?? parentRecord?.name ?? "…")
    : undefined;
  // Only a valid name previews: `app/prod` typed as a name is refused,
  // not nested.
  const validName = name && !validateEnvironmentName(name) ? name.trim() : "";
  const location = `${parentPath ? parentPath + "/" : ""}${validName || "<name>"}`;
  return (
    <Stack
      gap="md"
      onClick={(e) => e.stopPropagation()}
      renderRoot={(props) => (
        <form
          {...props}
          onSubmit={form.onSubmit((values) =>
            mutate({
              ...values,
              name: values.name.trim(),
              parent: values.parent || undefined,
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
        description={
          <>
            Path: <InlineCode>{location}</InlineCode>.
          </>
        }
        key={form.key("name")}
      />
      {!lockedParent && (
        <ResourceSelector
          type="Environment"
          label="Parent"
          description={`Optional. The parent to nest under.`}
          selected={parent}
          onSelect={(id) => form.setFieldValue("parent", id || undefined)}
          // Only where the client may nest it: Core refuses the
          // others.
          filter={(option) =>
            mayCreateUnder(option as Types.EnvironmentRecord, implied)
          }
          withinPortal={false}
          clearable
          placeholder="Root (no parent)"
        />
      )}
      <TextInput
        {...form.getInputProps("description")}
        label="Description"
        placeholder="Enter description"
        key={form.key("description")}
      />
      <ResourceSelector
        type="EncryptionKey"
        label="Encryption Key"
        selected={form.getValues().encryption_key}
        onSelect={(id) => form.setFieldValue("encryption_key", id)}
        withinPortal={false}
        autoSelect="default"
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
