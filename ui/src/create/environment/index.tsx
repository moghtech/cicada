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
import { Button, Popover, Stack, TextInput } from "@mantine/core";
import { useForm } from "@mantine/form";
import { useDisclosure } from "@mantine/hooks";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import { Plus } from "lucide-react";
import { useShiftKeyListener } from "mogh_ui";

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
  const [opened, { open, close, toggle }] = useDisclosure(false);
  useShiftKeyListener("N", () => !disableKeyboardShortcut && open());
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
        <CreateEnvironmentForm close={close} lockedParent={parent} />
      </Popover.Dropdown>
    </Popover>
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
  // path reads the child: nesting it takes secret:read on the
  // parent too.
  const implied = useImpliedGroupAccess();
  const impliedOn = implied.users || implied.devices;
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
            The name is one path segment; the environment lives at{" "}
            <InlineCode>{location}</InlineCode>.
          </>
        }
        key={form.key("name")}
      />
      {!lockedParent && (
        <ResourceSelector
          type="Environment"
          label="Parent"
          description={`Optional. The new environment inherits the parent's secrets and mappings beneath its own. Nesting under a parent takes environment:attach${impliedOn ? " and secret:read" : ""} on it.`}
          selected={parent}
          onSelect={(id) => form.setFieldValue("parent", id || undefined)}
          // Only where the client may nest it: Core refuses the
          // others.
          filter={(option) =>
            mayCreateUnder(option as Types.EnvironmentRecord, impliedOn)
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
