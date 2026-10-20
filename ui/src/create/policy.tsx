import CreateDraftPopover, {
  DraftFormHeader,
} from "@/components/create-draft-popover";
import { EnableSwitch } from "mogh_ui";
import {
  impliedGroupAccessSubjects,
  useImpliedGroupAccess,
  useInvalidate,
  useWrite,
} from "@/lib/hooks";
import { Button, Group, Stack, TextInput } from "@mantine/core";
import { useForm } from "@mantine/form";
import { notifications } from "@mantine/notifications";
import { Plus } from "lucide-react";
import GroupMultiSelector from "@/components/group-multi-selector";
import IdMultiSelector from "@/components/id-multi-selector";
import { labelError } from "@/lib/names";

const EMPTY_DRAFT = {
  name: "",
  groups: [] as string[],
  environments: [] as string[],
  all_environments: false,
  secret_write: false,
  filesystems: [] as string[],
  all_filesystems: false,
  filesystem_write: false,
  encryption_keys: [] as string[],
  all_encryption_keys: false,
  enabled: true,
};

type PolicyDraft = typeof EMPTY_DRAFT;

export default function CreatePolicy() {
  return (
    <CreateDraftPopover
      label="Create Policy"
      draftKey="create-policy-draft-v1"
      emptyDraft={EMPTY_DRAFT}
    >
      {(props) => <CreatePolicyForm {...props} />}
    </CreateDraftPopover>
  );
}

function CreatePolicyForm({
  close,
  draft,
  setDraft,
}: {
  close: () => void;
  draft: PolicyDraft;
  setDraft: (draft: PolicyDraft) => void;
}) {
  const inv = useInvalidate();
  const impliedGroupAccess = useImpliedGroupAccess();
  const impliedSubjects = impliedGroupAccessSubjects(impliedGroupAccess);
  const { mutate, isPending } = useWrite("CreatePolicy", {
    onSuccess: ({}) => {
      notifications.show({
        message: "Created policy.",
        color: "green",
      });
      inv(["ListPolicies"], ["ListGroups"]);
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
      name: labelError,
    },
    onValuesChange: setDraft,
  });
  const clear = () => {
    form.setValues(EMPTY_DRAFT);
    form.resetDirty(EMPTY_DRAFT);
    setDraft(EMPTY_DRAFT);
  };

  return (
    <Stack
      gap="md"
      onClick={(e) => e.stopPropagation()}
      renderRoot={(props) => (
        <form {...props} onSubmit={form.onSubmit((form) => mutate(form))} />
      )}
    >
      <DraftFormHeader title="New Policy" onClear={clear} />
      <TextInput
        {...form.getInputProps("name")}
        autoFocus
        label="Name"
        description="Name this policy"
        placeholder="Enter name"
        key={form.key("name")}
      />
      <GroupMultiSelector
        {...form.getInputProps("groups")}
        label="Groups"
        description={
          "Select groups which gain access by this policy." +
          (impliedSubjects
            ? ` ${impliedSubjects} in a group already read the environment and filesystem named like it.${impliedGroupAccess.users ? " Users also use the encryption key named like it through the WrapKey / UnwrapKey API." : ""}`
            : "")
        }
        comboboxProps={{ withinPortal: false }}
        key={form.key("groups")}
      />

      {/* The all_* flags are read from `draft` (fed by onValuesChange),
          not form.values: the form is uncontrolled, so its values
          would not re-render these props. */}
      <IdMultiSelector
        type="Environment"
        {...form.getInputProps("environments")}
        label="Environments"
        description="Select environments the groups can access. A granted environment brings what it inherits from its ancestors, but not its child environments."
        placeholder={
          draft.all_environments ? "All environments" : "Select environments"
        }
        disabled={draft.all_environments}
        comboboxProps={{ withinPortal: false }}
        key={form.key("environments")}
        mt="-4px"
      />
      <Group justify="end" gap="lg" mb="md">
        <EnableSwitch
          {...form.getInputProps("all_environments", { type: "checkbox" })}
          label="All environments"
          key={form.key("all_environments")}
          toggleOnEnter
        />
        <EnableSwitch
          {...form.getInputProps("secret_write", { type: "checkbox" })}
          label="Write access to secrets"
          key={form.key("secret_write")}
          toggleOnEnter
        />
      </Group>

      <IdMultiSelector
        type="Filesystem"
        {...form.getInputProps("filesystems")}
        label="Filesystems"
        description="Select filesystems the groups can access."
        placeholder={
          draft.all_filesystems ? "All filesystems" : "Select filesystems"
        }
        disabled={draft.all_filesystems}
        comboboxProps={{ withinPortal: false }}
        key={form.key("filesystems")}
      />
      <Group justify="end" gap="lg" mb="md">
        <EnableSwitch
          {...form.getInputProps("all_filesystems", { type: "checkbox" })}
          label="All filesystems"
          key={form.key("all_filesystems")}
          toggleOnEnter
        />
        <EnableSwitch
          {...form.getInputProps("filesystem_write", { type: "checkbox" })}
          label="Write access to filesystems"
          key={form.key("filesystem_write")}
          toggleOnEnter
        />
      </Group>

      <IdMultiSelector
        type="EncryptionKey"
        {...form.getInputProps("encryption_keys")}
        label="Encryption keys"
        description="Select encryption keys the groups may use through the WrapKey / UnwrapKey API, while the key holds the KMS flag."
        placeholder={
          draft.all_encryption_keys
            ? "All encryption keys"
            : "Select encryption keys"
        }
        disabled={draft.all_encryption_keys}
        comboboxProps={{ withinPortal: false }}
        key={form.key("encryption_keys")}
      />
      <Group justify="end" gap="lg">
        <EnableSwitch
          {...form.getInputProps("all_encryption_keys", { type: "checkbox" })}
          label="All encryption keys"
          key={form.key("all_encryption_keys")}
          toggleOnEnter
        />
      </Group>

      <Button
        leftSection={<Plus size="1rem" />}
        type="submit"
        loading={isPending}
        disabled={!form.isValid()}
      >
        Create Policy
      </Button>
    </Stack>
  );
}
