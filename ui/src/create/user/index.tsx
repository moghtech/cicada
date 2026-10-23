import CidrWhitelistInput from "@/components/cidr-whitelist-input";
import CreateDraftPopover, {
  DraftFormHeader,
} from "@/components/create-draft-popover";
import GroupMultiSelector from "@/components/group-multi-selector";
import { groupsRequired, managedGroups, useMyAccess } from "@/lib/access";
import { useInvalidate, useWrite } from "@/lib/hooks";
import {
  Button,
  Group,
  PasswordInput,
  Stack,
  Text,
  TextInput,
} from "@mantine/core";
import { useForm } from "@mantine/form";
import { notifications } from "@mantine/notifications";
import { Plus } from "lucide-react";
import { EnableSwitch } from "mogh_ui";

const EMPTY_DRAFT = {
  username: "",
  /** Never persisted: always `""` in the stored draft. */
  password: "",
  /** Never persisted: always `""` in the stored draft. */
  passwordConfirm: "",
  groups: [] as string[],
  cidr_whitelist: [] as string[],
  admin: false,
  enabled: true,
};

type UserDraft = typeof EMPTY_DRAFT;

/** Create a user. Core needs a recent login for an admin (the
 * reauthentication prompt otherwise: the login page and back), so
 * the form keeps its draft. */
export default function CreateUser() {
  return (
    <CreateDraftPopover
      label="Create User"
      draftKey="create-user-draft-v1"
      emptyDraft={EMPTY_DRAFT}
    >
      {(props) => <CreateUserForm {...props} />}
    </CreateDraftPopover>
  );
}

function CreateUserForm({
  close,
  draft,
  setDraft,
}: {
  close: () => void;
  draft: UserDraft;
  setDraft: (draft: UserDraft) => void;
}) {
  const inv = useInvalidate();
  const access = useMyAccess();
  // Only an admin grants the admin flag (403 for anyone else).
  const callerAdmin = access.admin;
  // Without user:create on every group, a new user takes a group.
  const groupsRule = groupsRequired(access, "user:create", "a user");
  const { mutate, isPending } = useWrite("CreateUser", {
    onSuccess: () => {
      notifications.show({ message: "Created user.", color: "green" });
      inv(["ListUsers"], ["ListGroups"]);
      setDraft(EMPTY_DRAFT);
      close();
    },
  });

  const form = useForm<UserDraft>({
    mode: "controlled",
    // A draft persisted before a field existed fills it from the
    // empty draft; a draft never fills the password.
    initialValues: {
      ...EMPTY_DRAFT,
      ...draft,
      password: "",
      passwordConfirm: "",
    },
    validate: {
      username: (username) =>
        username.length ? null : "Username cannot be empty",
      // No password rule: Core checks a password, and takes a user
      // without one, who cannot log in at all (see its description:
      // nobody can set it for them later).
      passwordConfirm: (passwordConfirm, form) =>
        passwordConfirm !== form.password ? "Passwords do not match" : null,
      groups: (groups) => (groups.length ? null : groupsRule),
    },
    // The password is a credential: it never sits in localStorage, so
    // it is stripped from the draft (with its confirmation).
    onValuesChange: (values) =>
      setDraft({ ...values, password: "", passwordConfirm: "" }),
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
        <form
          {...props}
          onSubmit={form.onSubmit(
            // Field by field: the form also holds the password
            // confirmation, which Core does not take.
            ({ username, password, groups, cidr_whitelist, enabled, admin }) =>
              mutate({
                username,
                password: password || undefined,
                groups,
                cidr_whitelist,
                enabled,
                // A draft's flag is sent by an admin only: for anyone
                // else the switch is hidden, so a restored flag could
                // neither be seen nor turned off.
                admin: callerAdmin && admin,
              }),
          )}
        />
      )}
    >
      <DraftFormHeader title="New User" onClear={clear} />
      <TextInput
        {...form.getInputProps("username")}
        autoFocus
        label="Username"
        placeholder="Enter username"
        key={form.key("username")}
      />
      <PasswordInput
        {...form.getInputProps("password")}
        label="Password"
        description="Without one the user cannot log in: no request sets another user's password, and an external login (OIDC, GitHub, Google) never adopts an existing user, it signs up a user of its own. People who log in through a provider sign up themselves."
        placeholder="Enter password"
        size="sm"
        key={form.key("password")}
      />
      <PasswordInput
        {...form.getInputProps("passwordConfirm")}
        label="Confirm password"
        placeholder="Confirm password"
        size="sm"
        key={form.key("passwordConfirm")}
      />
      <GroupMultiSelector
        {...form.getInputProps("groups")}
        label="Groups"
        description={groupsRule ?? undefined}
        comboboxProps={{ withinPortal: false }}
        key={form.key("groups")}
        // Only groups the client manages: Core refuses a new
        // user outside them.
        within={managedGroups(access, "user:create")}
      />
      <CidrWhitelistInput
        {...form.getInputProps("cidr_whitelist")}
        label="Source IP whitelist"
        description="CIDR ranges or ips the user may access Cicada from. Empty allows all ips."
        key={form.key("cidr_whitelist")}
      />
      {callerAdmin && (
        <Group justify="space-between">
          <Text>Admin</Text>
          <EnableSwitch
            {...form.getInputProps("admin", { type: "checkbox" })}
            key={form.key("admin")}
            aria-label="Admin"
            toggleOnEnter
          />
        </Group>
      )}
      <Button
        leftSection={<Plus size="1rem" />}
        type="submit"
        loading={isPending}
        disabled={!form.isValid()}
      >
        Create User
      </Button>
    </Stack>
  );
}
