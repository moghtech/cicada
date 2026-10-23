import CapabilityPicker from "@/components/capability-picker";
import CreateDraftPopover, {
  DraftFormHeader,
} from "@/components/create-draft-popover";
import { usePolicyCatalog } from "@/components/policy-grants";
import { inCatalogOrder } from "@/lib/capabilities";
import { useInvalidate, useWrite } from "@/lib/hooks";
import { roleNameError } from "@/lib/names";
import { Button, Input, Stack, TextInput } from "@mantine/core";
import { useForm } from "@mantine/form";
import { notifications } from "@mantine/notifications";
import { Plus } from "lucide-react";
import { Types } from "cicada_client";
import { useEffect, useMemo } from "react";

const EMPTY_DRAFT = {
  name: "",
  description: "",
  capabilities: [] as Types.Capability[],
};

type RoleDraft = typeof EMPTY_DRAFT;

export default function CreateRole() {
  return (
    <CreateDraftPopover
      label="Create Role"
      draftKey="create-role-draft-v1"
      emptyDraft={EMPTY_DRAFT}
    >
      {(props) => <CreateRoleForm {...props} />}
    </CreateDraftPopover>
  );
}

function CreateRoleForm({
  close,
  draft,
  setDraft,
}: {
  close: () => void;
  draft: RoleDraft;
  setDraft: (draft: RoleDraft) => void;
}) {
  const inv = useInvalidate();
  const catalog = usePolicyCatalog();
  // Creating a role grants nothing: a policy granting it is checked
  // when it does. So every capability is offered.
  const offered = useMemo(() => ({ ...catalog, held: () => true }), [catalog]);
  const { mutate, isPending } = useWrite("CreateRole", {
    onSuccess: () => {
      notifications.show({ message: "Created role.", color: "green" });
      inv(["ListRoles"]);
      setDraft(EMPTY_DRAFT);
      close();
    },
  });
  const form = useForm({
    mode: "uncontrolled",
    // Drafts persisted before a field existed fill it from the
    // empty draft.
    initialValues: { ...EMPTY_DRAFT, ...draft },
    validate: {
      name: (name) => roleNameError(name, catalog.roles),
    },
    // Show the name rule's message as it is typed: the disabled
    // submit button never lets `onSubmit` validate.
    validateInputOnChange: ["name"],
    onValuesChange: setDraft,
  });
  // A name typed before the roles came in is checked against them
  // once they do: the form does not wait for them.
  useEffect(() => {
    if (catalog.roles && form.getValues().name) form.validateField("name");
    // `form` is a new object each render: the roles alone count.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [catalog.roles]);
  const clear = () => {
    form.setValues(EMPTY_DRAFT);
    form.resetDirty(EMPTY_DRAFT);
    setDraft(EMPTY_DRAFT);
  };

  // Read from `draft` (fed by onValuesChange), not form.values: the
  // form is uncontrolled, so its values would not re-render the
  // checklist.
  const capabilities = { ...EMPTY_DRAFT, ...draft }.capabilities;

  return (
    <Stack
      gap="md"
      onClick={(e) => e.stopPropagation()}
      renderRoot={(props) => (
        <form
          {...props}
          onSubmit={form.onSubmit((values) =>
            mutate({
              // The request's fields alone: a draft may carry more.
              name: values.name.trim(),
              description: values.description,
              capabilities: values.capabilities,
            }),
          )}
        />
      )}
    >
      <DraftFormHeader title="New Role" onClear={clear} />
      <TextInput
        {...form.getInputProps("name")}
        autoFocus
        label="Name"
        description="Name this role. Policies grant it by its id, so a rename changes nothing they grant."
        placeholder="Enter name"
        key={form.key("name")}
      />
      <TextInput
        {...form.getInputProps("description")}
        label="Description"
        description="What the role is for."
        placeholder="Enter description"
        key={form.key("description")}
      />

      <Input.Wrapper
        labelElement="div"
        label="Capabilities"
        description="The capabilities the role holds. A policy granting the role grants them over its scopes. Write does not imply read."
      >
        <Stack mt="xs">
          <CapabilityPicker
            value={capabilities}
            onChange={(capabilities) =>
              form.setFieldValue(
                "capabilities",
                inCatalogOrder(capabilities, catalog.capabilities),
              )
            }
            // A role holds capabilities alone, never other roles.
            roles={[]}
            catalog={offered}
          />
        </Stack>
      </Input.Wrapper>

      <Button
        leftSection={<Plus size="1rem" />}
        type="submit"
        loading={isPending}
        disabled={!form.isValid()}
      >
        Create Role
      </Button>
    </Stack>
  );
}
