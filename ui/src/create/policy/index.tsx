import CreateDraftPopover, {
  DraftFormHeader,
} from "@/components/create-draft-popover";
import { PolicyGroupsPicker } from "@/components/policy-grants";
import { managedGroups, reachesPolicy, useMyAccess } from "@/lib/access";
import {
  impliedGroupAccessSubjects,
  useImpliedGroupAccess,
  useInvalidate,
  useWrite,
} from "@/lib/hooks";
import { labelError } from "@/lib/names";
import { Button, Stack, TextInput } from "@mantine/core";
import { useForm } from "@mantine/form";
import { notifications } from "@mantine/notifications";
import { Plus } from "lucide-react";
import { useNavigate } from "react-router-dom";

const EMPTY_DRAFT = {
  name: "",
  groups: [] as string[],
};

type PolicyDraft = typeof EMPTY_DRAFT;

/**
 * Create a policy by its name and groups. What it grants (roles,
 * capabilities and the scopes they apply to) is set on its page,
 * which opens once it is created: a new policy grants nothing yet.
 */
export default function CreatePolicy() {
  return (
    <CreateDraftPopover
      label="Create Policy"
      // v4: the name and the groups alone (v3 drafted the grants and
      // scopes here, which the policy's page edits now).
      draftKey="create-policy-draft-v4"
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
  const nav = useNavigate();
  const impliedGroupAccess = useImpliedGroupAccess();
  const impliedSubjects = impliedGroupAccessSubjects(impliedGroupAccess);
  // `policy:create` reaches the policies of its managed groups (an
  // admin's: every policy): the picker offers those groups alone.
  const access = useMyAccess();
  const groupsWithin = managedGroups(access, "policy:create");
  const { mutate, isPending } = useWrite("CreatePolicy", {
    onSuccess: (policy) => {
      notifications.show({ message: "Created policy.", color: "green" });
      inv(["ListPolicies"], ["ListGroups"]);
      setDraft(EMPTY_DRAFT);
      close();
      // Its grants are set there.
      nav(`/policies/${policy.id}`);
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

  // Read from `draft` (fed by onValuesChange), not form.values: the
  // form is uncontrolled, so its values would not re-render the
  // picker.
  const groups = { ...EMPTY_DRAFT, ...draft }.groups;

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
              name: values.name,
              enabled: true,
              groups: values.groups,
            }),
          )}
        />
      )}
    >
      <DraftFormHeader title="New Policy" onClear={clear} />
      <TextInput
        {...form.getInputProps("name")}
        autoFocus
        label="Name"
        description="Name this policy. Its roles, capabilities and scopes are set on its page, which opens once it is created."
        placeholder="Enter name"
        key={form.key("name")}
      />
      <PolicyGroupsPicker
        value={groups}
        onChange={(groups) => form.setFieldValue("groups", groups)}
        label="Groups"
        description={
          (groupsWithin === "all"
            ? "Select groups which gain access by this policy, or all users."
            : "Select groups which gain access by this policy, among the groups you manage.") +
          (impliedSubjects
            ? ` ${impliedSubjects} in a group already read the environment and filesystem named like it.${impliedGroupAccess.users ? " Users also use the encryption key named like it through the WrapKey / UnwrapKey API." : ""}`
            : "")
        }
        within={groupsWithin}
        withinPortal={false}
      />

      <Button
        leftSection={<Plus size="1rem" />}
        type="submit"
        loading={isPending}
        // Core refuses a policy out of the client's reach: one of no
        // group (the empty pick) short of every group, or groups a
        // kept draft holds past the managed ones.
        disabled={
          !form.isValid() || !reachesPolicy(access, "policy:create", { groups })
        }
      >
        Create Policy
      </Button>
    </Stack>
  );
}
