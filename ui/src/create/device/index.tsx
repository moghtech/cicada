import CreateDraftPopover, {
  DraftFormHeader,
} from "@/components/create-draft-popover";
import { useInvalidate, useWrite } from "@/lib/hooks";
import { Button, Select, Stack, TextInput } from "@mantine/core";
import { useForm } from "@mantine/form";
import { notifications } from "@mantine/notifications";
import { Plus } from "lucide-react";
import GroupMultiSelector from "@/components/group-multi-selector";
import { groupsRequired, managedGroups, useMyAccess } from "@/lib/access";
import {
  keyMaxAgeOption,
  keyMaxAgeOptions,
} from "@/components/key-max-age-selector";
import { draftPublicKey, KEY_HINTS } from "@/lib/signing-key";
import { labelError } from "@/lib/names";
import { CidrWhitelistInput, publicKeyError, publicKeyValue } from "mogh_ui";

const EMPTY_DRAFT = {
  name: "",
  enabled: true,
  groups: [] as string[],
  cidr_whitelist: [] as string[],
  public_key: "",
  /** Seconds, as the select's string value. */
  key_max_age_secs: "0",
};

type DeviceDraft = typeof EMPTY_DRAFT;

/** Create a device by hand, with a public key of its own (as the
 * device logs it: `<public key>.<fingerprint>`, enrolled with its
 * post-quantum key from the start), or without one: prepared with its
 * groups and settings, it connects once a recovery key (its page)
 * gives it its first key. Core needs a
 * recent login for a public key (the reauthentication prompt
 * otherwise: the login page and back), so the form keeps its
 * draft. */
export default function CreateDevice() {
  return (
    <CreateDraftPopover
      label="Create Device"
      draftKey="create-device-draft-v1"
      emptyDraft={EMPTY_DRAFT}
    >
      {(props) => <CreateDeviceForm {...props} />}
    </CreateDraftPopover>
  );
}

function CreateDeviceForm({
  close,
  draft,
  setDraft,
}: {
  close: () => void;
  draft: DeviceDraft;
  setDraft: (draft: DeviceDraft) => void;
}) {
  const inv = useInvalidate();
  const access = useMyAccess();
  // Without device:create on every group, a new device takes a
  // group.
  const groupsRule = groupsRequired(access, "device:create");
  const { mutate, isPending } = useWrite("CreateDevice", {
    // What was sent tells a device without a key: the answer holds
    // its keys with device:read alone.
    onSuccess: (_, { public_keys }) => {
      notifications.show({
        message: public_keys?.length
          ? "Created device."
          : "Created device. Give it a recovery key on its page to connect.",
        color: "green",
      });
      inv(["ListDevices"], ["ListGroups"]);
      setDraft(EMPTY_DRAFT);
      close();
    },
  });
  const form = useForm<DeviceDraft>({
    mode: "uncontrolled",
    // A draft persisted before a field existed fills it from the
    // empty draft. The draft keeps the public key once it is one
    // (`draftPublicKey`): a private key pasted in its place never
    // reaches localStorage.
    initialValues: {
      ...EMPTY_DRAFT,
      ...draft,
      public_key: draftPublicKey(draft.public_key, KEY_HINTS.device),
      key_max_age_secs: keyMaxAgeOption(draft.key_max_age_secs),
    },
    // The submit button is disabled while the key is refused: its
    // hint shows as it is pasted, not on a submit which can't happen.
    validateInputOnChange: ["public_key"],
    validate: {
      name: labelError,
      // None creates the device without a key.
      public_key: (public_key: string) =>
        publicKeyError(public_key, KEY_HINTS.device),
      groups: (groups: string[]) => (groups.length ? null : groupsRule),
    },
    onValuesChange: (values) =>
      setDraft({
        ...values,
        public_key: draftPublicKey(values.public_key, KEY_HINTS.device),
      }),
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
          onSubmit={form.onSubmit(({ public_key, key_max_age_secs, ...form }) =>
            mutate({
              ...form,
              public_keys: public_key.trim()
                ? [publicKeyValue(public_key)]
                : [],
              key_max_age_secs: Number(key_max_age_secs),
            }),
          )}
        />
      )}
    >
      <DraftFormHeader title="New Device" onClear={clear} />
      <TextInput
        {...form.getInputProps("name")}
        autoFocus
        label="Name"
        placeholder="Enter name"
        key={form.key("name")}
      />
      <TextInput
        {...form.getInputProps("public_key")}
        label="Public Key"
        description="As the device logs it when it starts, with the fingerprint of its post-quantum key. Leave empty to connect the device with a recovery key."
        placeholder="Enter key"
        key={form.key("public_key")}
      />
      <Select
        {...form.getInputProps("key_max_age_secs")}
        label="Key max age"
        description="How long each key authenticates."
        data={keyMaxAgeOptions()}
        allowDeselect={false}
        comboboxProps={{ withinPortal: false }}
        key={form.key("key_max_age_secs")}
      />
      <GroupMultiSelector
        {...form.getInputProps("groups")}
        label="Groups"
        description={groupsRule ?? undefined}
        comboboxProps={{ withinPortal: false }}
        key={form.key("groups")}
        // Only groups the client manages: Core refuses a new
        // device outside them.
        within={managedGroups(access, "device:create")}
      />
      <CidrWhitelistInput
        {...form.getInputProps("cidr_whitelist")}
        label="Source IP whitelist"
        description="IP ranges the device may connect from. Empty allows all."
        key={form.key("cidr_whitelist")}
      />
      <Button
        leftSection={<Plus size="1rem" />}
        type="submit"
        loading={isPending}
        disabled={!form.isValid()}
      >
        Create Device
      </Button>
    </Stack>
  );
}
