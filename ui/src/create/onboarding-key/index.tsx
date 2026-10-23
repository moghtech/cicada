import CidrWhitelistInput from "@/components/cidr-whitelist-input";
import CreateDraftPopover, {
  DraftFormHeader,
} from "@/components/create-draft-popover";
import {
  expiresTimestamp,
  restoredExpiresDraft,
  type ExpiresOption,
} from "@/lib/expires";
import { useInvalidate, useWrite } from "@/lib/hooks";
import { Button, PasswordInput, Select, Stack, TextInput } from "@mantine/core";
import { useForm } from "@mantine/form";
import { notifications } from "@mantine/notifications";
import { Plus } from "lucide-react";
import { RevealOnce } from "mogh_ui";
import { useState } from "react";
import GroupMultiSelector from "@/components/group-multi-selector";
import { groupsRequired, managedGroups, useMyAccess } from "@/lib/access";
import TrustedIssuerRuleSelector from "@/components/trusted-issuer-rule-selector";
import {
  deleteAfterDisconnectOption,
  deleteAfterDisconnectOptions,
} from "@/components/delete-after-disconnect-selector";
import {
  keyMaxAgeOption,
  keyMaxAgeOptions,
} from "@/components/key-max-age-selector";
import {
  onboardingPrivateKeyError,
  onboardingPrivateKeyValue,
} from "@/lib/cicada";
import { labelError } from "@/lib/names";

const EXPIRES_OPTIONS = [
  "1 day",
  "7 days",
  "30 days",
  "Never",
] as const satisfies readonly ExpiresOption[];
type ExpiresOptions = (typeof EXPIRES_OPTIONS)[number];

/** What the key is presented as: a key pair the device signs with,
 * or a trusted issuer rule whose platform tokens onboard. */
const CREDENTIALS = [
  { value: "key", label: "Key pair" },
  { value: "issuer", label: "Trusted issuer rule" },
] as const;
type Credential = (typeof CREDENTIALS)[number]["value"];

const EMPTY_DRAFT = {
  name: "",
  expires: "1 day" as ExpiresOptions,
  /** Seconds, as the select's string value. */
  device_key_max_age_secs: "0",
  /** Seconds, as the select's string value. */
  device_delete_after_disconnect_secs: "0",
  groups: [] as string[],
  cidr_whitelist: [] as string[],
  credential: "key" as Credential,
  /** The trusted issuer and rule a bound key is presented through. */
  issuer_id: "",
  rule_id: "",
  /** Never persisted: always `""` in the stored draft. */
  private_key: "",
};

type OnboardingKeyDraft = typeof EMPTY_DRAFT;

/** Create an onboarding key. Core needs a recent login for it (the
 * reauthentication prompt otherwise: the login page and back), so
 * the form keeps its draft. */
export default function CreateOnboardingKey() {
  return (
    <CreateDraftPopover
      label="Create Onboarding Key"
      draftKey="create-onboarding-key-draft-v1"
      emptyDraft={EMPTY_DRAFT}
    >
      {(props) => <CreateOnboardingKeyForm {...props} />}
    </CreateDraftPopover>
  );
}

function CreateOnboardingKeyForm({
  close,
  draft,
  setDraft,
}: {
  close: () => void;
  draft: OnboardingKeyDraft;
  setDraft: (draft: OnboardingKeyDraft) => void;
}) {
  const inv = useInvalidate();
  const access = useMyAccess();
  // Without onboarding_key:create on every group, a new key takes a
  // group.
  const groupsRule = groupsRequired(
    access,
    "onboarding_key:create",
    "an onboarding key",
  );
  const [createdPrivateKey, setCreatedPrivateKey] = useState<string | null>(
    null,
  );
  const { mutate, isPending } = useWrite("CreateOnboardingKey", {
    onSuccess: ({ private_key }) => {
      notifications.show({
        message: "Created onboarding key.",
        color: "green",
      });
      inv(["ListOnboardingKeys"]);
      setDraft(EMPTY_DRAFT);
      if (private_key) {
        setCreatedPrivateKey(private_key);
      } else {
        close();
      }
    },
  });
  const form = useForm<OnboardingKeyDraft>({
    mode: "uncontrolled",
    // A draft persisted before a field existed fills it from the
    // empty draft; a draft never fills the key.
    initialValues: {
      ...restoredExpiresDraft(EMPTY_DRAFT, draft, EXPIRES_OPTIONS),
      device_key_max_age_secs: keyMaxAgeOption(draft.device_key_max_age_secs),
      device_delete_after_disconnect_secs: deleteAfterDisconnectOption(
        draft.device_delete_after_disconnect_secs,
      ),
      private_key: "",
    },
    validate: {
      name: labelError,
      private_key: (value, values) =>
        values.credential === "key" ? onboardingPrivateKeyError(value) : null,
      issuer_id: (value, values) =>
        values.credential === "issuer" && !value.trim()
          ? "Pick a trusted issuer"
          : null,
      rule_id: (value, values) =>
        values.credential === "issuer" && !value.trim() ? "Pick a rule" : null,
      groups: (groups) => (groups.length ? null : groupsRule),
    },
    // A pre-existing private key is the key devices onboard with:
    // it never sits in localStorage, so it is stripped from the
    // draft.
    onValuesChange: (values) => setDraft({ ...values, private_key: "" }),
  });
  const clear = () => {
    form.setValues(EMPTY_DRAFT);
    form.resetDirty(EMPTY_DRAFT);
    setDraft(EMPTY_DRAFT);
    setCredential(EMPTY_DRAFT.credential);
    setRule({ issuer_id: "", rule_id: "" });
  };
  // The fields shown follow the credential picked, and the rule
  // selector shows what was picked (the form is uncontrolled: its
  // values do not re-render); the form holds both for the draft,
  // the validation and the submit.
  const [credential, setCredential] = useState<Credential>(
    draft.credential ?? "key",
  );
  form.watch("credential", ({ value }) => setCredential(value));
  const [rule, setRule] = useState({
    issuer_id: draft.issuer_id ?? "",
    rule_id: draft.rule_id ?? "",
  });
  const pickRule = (picked: { issuer_id: string; rule_id: string }) => {
    setRule(picked);
    form.setFieldValue("issuer_id", picked.issuer_id);
    form.setFieldValue("rule_id", picked.rule_id);
  };

  if (createdPrivateKey) {
    return (
      <RevealOnce
        confirmSaved
        message="Save the onboarding key. It cannot be retrieved again later."
        values={[
          { label: "Private key", value: createdPrivateKey, monospace: true },
        ]}
        onDone={close}
      />
    );
  }

  return (
    <Stack
      gap="md"
      onClick={(e) => e.stopPropagation()}
      renderRoot={(props) => (
        <form
          {...props}
          onSubmit={form.onSubmit((form) =>
            mutate({
              name: form.name,
              groups: form.groups,
              cidr_whitelist: form.cidr_whitelist,
              expires: expiresTimestamp(form.expires),
              device_key_max_age_secs: Number(form.device_key_max_age_secs),
              device_delete_after_disconnect_secs: Number(
                form.device_delete_after_disconnect_secs,
              ),
              enabled: true,
              ...(form.credential === "issuer"
                ? {
                    private_key: undefined,
                    issuer_id: form.issuer_id.trim(),
                    rule_id: form.rule_id.trim(),
                  }
                : {
                    private_key: onboardingPrivateKeyValue(form.private_key),
                  }),
            }),
          )}
        />
      )}
    >
      <DraftFormHeader title="New Onboarding Key" onClear={clear} />
      <TextInput
        {...form.getInputProps("name")}
        autoFocus
        label="Name"
        placeholder="Enter name"
        key={form.key("name")}
      />
      <Select
        {...form.getInputProps("expires")}
        label="Expires"
        data={EXPIRES_OPTIONS}
        comboboxProps={{ withinPortal: false }}
        key={form.key("expires")}
      />
      <Select
        {...form.getInputProps("credential")}
        label="Credential"
        description="A key pair devices sign their onboarding with, or a trusted issuer rule: devices then onboard by presenting a platform token the rule accepts (a Kubernetes service account token, say), and no key is handed out."
        data={CREDENTIALS}
        allowDeselect={false}
        comboboxProps={{ withinPortal: false }}
        key={form.key("credential")}
      />
      {credential === "issuer" && (
        <TrustedIssuerRuleSelector
          value={rule}
          onChange={pickRule}
          issuerError={form.errors.issuer_id}
          ruleError={form.errors.rule_id}
          selectProps={{ comboboxProps: { withinPortal: false } }}
        />
      )}
      <GroupMultiSelector
        {...form.getInputProps("groups")}
        label="Groups"
        description={groupsRule ?? undefined}
        comboboxProps={{ withinPortal: false }}
        key={form.key("groups")}
        // Only groups the client manages: Core refuses a new
        // onboarding key outside them.
        within={managedGroups(access, "onboarding_key:create")}
      />
      <CidrWhitelistInput
        {...form.getInputProps("cidr_whitelist")}
        label="Source IP whitelist"
        description="CIDR ranges or ips the key may onboard devices from; onboarded devices inherit it unless they declare their own. Empty allows all ips."
        key={form.key("cidr_whitelist")}
      />
      {credential === "key" && (
        <PasswordInput
          {...form.getInputProps("private_key")}
          label="Pre-existing Key (Optional)"
          description="An Ed25519 private key as PKCS#8 (PEM or base64 DER), or exactly 32 raw bytes used as the key itself (not a key file's path). Empty: Core generates one."
          placeholder="Enter key"
          key={form.key("private_key")}
        />
      )}
      <Select
        {...form.getInputProps("device_key_max_age_secs")}
        label="Device key max age"
        description="Devices onboarded with this key get this key max age."
        data={keyMaxAgeOptions()}
        allowDeselect={false}
        comboboxProps={{ withinPortal: false }}
        key={form.key("device_key_max_age_secs")}
      />
      <Select
        {...form.getInputProps("device_delete_after_disconnect_secs")}
        label="Delete devices after disconnect"
        description="Creates ephemeral devices. Core deletes a device onboarded with this key after this amount of time has passed with no activity."
        data={deleteAfterDisconnectOptions()}
        allowDeselect={false}
        comboboxProps={{ withinPortal: false }}
        key={form.key("device_delete_after_disconnect_secs")}
      />
      <Button
        leftSection={<Plus size="1rem" />}
        type="submit"
        loading={isPending}
        disabled={!form.isValid()}
      >
        Create Onboarding Key
      </Button>
    </Stack>
  );
}
