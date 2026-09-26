import { EnableSwitch, useShiftKeyListener } from "mogh_ui";
import { useInvalidate, useWrite } from "@/lib/hooks";
import {
  ActionIcon,
  Button,
  Group,
  Popover,
  Stack,
  Text,
  TextInput,
  Tooltip,
} from "@mantine/core";
import { useForm } from "@mantine/form";
import { useDisclosure, useLocalStorage } from "@mantine/hooks";
import { notifications } from "@mantine/notifications";
import { Plus, X } from "lucide-react";
import GroupMultiSelector from "@/components/group-multi-selector";
import IdMultiSelector from "@/components/id-multi-selector";

const EMPTY_DRAFT = {
  name: "",
  groups: [] as string[],
  filesystems: [] as string[],
  all_filesystems: false,
  environments: [] as string[],
  all_environments: false,
  filesystem_write: false,
  secret_write: false,
  enabled: true,
};

type PolicyDraft = typeof EMPTY_DRAFT;

export default function CreatePolicy() {
  const [opened, { open, close, toggle }] = useDisclosure(false);
  useShiftKeyListener("N", () => open());
  // The dropdown unmounts on close, so the in-progress policy
  // lives here (persisted) and is restored when reopened.
  const [draft, setDraft] = useLocalStorage<PolicyDraft>({
    key: "create-policy-draft-v1",
    defaultValue: EMPTY_DRAFT,
    getInitialValueInEffect: false,
  });
  return (
    <Popover
      opened={opened}
      position="bottom-start"
      offset={16}
      width="500"
      onChange={toggle}
      trapFocus
    >
      <Popover.Target>
        <Button onClick={toggle} leftSection={<Plus size="1rem" />}>
          Create Policy
        </Button>
      </Popover.Target>
      <Popover.Dropdown
        p="1rem"
        mah="calc(100vh - 300px)"
        style={{ overflowY: "auto" }}
      >
        <CreatePolicyForm close={close} draft={draft} setDraft={setDraft} />
      </Popover.Dropdown>
    </Popover>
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
      name: (name) => (name.length ? null : "Name cannot be empty"),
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
      <Group justify="space-between">
        <Text fw="bold">New Policy</Text>
        <Tooltip label="Clear draft">
          <ActionIcon
            variant="subtle"
            color="gray"
            onClick={clear}
            aria-label="Clear draft"
          >
            <X size="1rem" />
          </ActionIcon>
        </Tooltip>
      </Group>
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
        description="Select groups which gain access by this policy."
        comboboxProps={{ withinPortal: false }}
        key={form.key("groups")}
      />

      {/* The all_* flags are read from `draft` (fed by onValuesChange),
          not form.values: the form is uncontrolled, so its values
          would not re-render these props. */}
      <IdMultiSelector
        type="Filesystem"
        {...form.getInputProps("filesystems")}
        label="Filesystems"
        description="Select filesystems which groups can access."
        placeholder={
          draft.all_filesystems ? "All filesystems" : "Select filesystems"
        }
        disabled={draft.all_filesystems}
        comboboxProps={{ withinPortal: false }}
        key={form.key("filesystems")}
      />
      <Group justify="end" gap="lg">
        <EnableSwitch
          {...form.getInputProps("all_filesystems", { type: "checkbox" })}
          label="All filesystems"
          key={form.key("all_filesystems")}
          onKeyDown={(e) => {
            e.stopPropagation();
            if (e.key === "Enter") {
              e.preventDefault();
              form.setFieldValue(
                "all_filesystems",
                !form.getValues().all_filesystems,
              );
            }
          }}
        />
        <EnableSwitch
          {...form.getInputProps("filesystem_write", { type: "checkbox" })}
          label="Write access to filesystems"
          key={form.key("filesystem_write")}
          onKeyDown={(e) => {
            e.stopPropagation();
            if (e.key === "Enter") {
              e.preventDefault();
              form.setFieldValue(
                "filesystem_write",
                !form.getValues().filesystem_write,
              );
            }
          }}
        />
      </Group>

      <IdMultiSelector
        type="Environment"
        {...form.getInputProps("environments")}
        label="Environments"
        description="Select secret environments whose secrets the groups can read, values included (secret reads, env file exports, Vault API reads, interpolation). A grant brings what an environment inherits from its ancestors, never its child environments."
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
          onKeyDown={(e) => {
            e.stopPropagation();
            if (e.key === "Enter") {
              e.preventDefault();
              form.setFieldValue(
                "all_environments",
                !form.getValues().all_environments,
              );
            }
          }}
        />
        <EnableSwitch
          {...form.getInputProps("secret_write", { type: "checkbox" })}
          label="Write access to secrets"
          key={form.key("secret_write")}
          onKeyDown={(e) => {
            e.stopPropagation();
            if (e.key === "Enter") {
              e.preventDefault();
              form.setFieldValue(
                "secret_write",
                !form.getValues().secret_write,
              );
            }
          }}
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
