import CidrWhitelistInput from "@/components/cidr-whitelist-input";
import { CreatePopover } from "@/components/create-draft-popover";
import { expiresTimestamp, type ExpiresOption } from "@/lib/expires";
import { useInvalidate, useWrite } from "@/lib/hooks";
import { Button, PasswordInput, Select, Stack, TextInput } from "@mantine/core";
import { useForm } from "@mantine/form";
import { notifications } from "@mantine/notifications";
import { Plus } from "lucide-react";
import { RevealOnce } from "mogh_ui";
import { useState } from "react";
import GroupMultiSelector from "@/components/group-multi-selector";
import { keyMaxAgeOptions } from "@/components/key-max-age-selector";
import {
  onboardingPrivateKeyError,
  onboardingPrivateKeyValue,
} from "@/lib/cicada";
import { labelError } from "@/lib/names";

export default function CreateOnboardingKey() {
  return (
    <CreatePopover label="Create Onboarding Key">
      {(close) => <CreateOnboardingKeyForm close={close} />}
    </CreatePopover>
  );
}

const EXPIRES_OPTIONS = [
  "1 day",
  "7 days",
  "30 days",
  "Never",
] as const satisfies readonly ExpiresOption[];
type ExpiresOptions = (typeof EXPIRES_OPTIONS)[number];
function CreateOnboardingKeyForm({ close }: { close: () => void }) {
  const inv = useInvalidate();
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
      if (private_key) {
        setCreatedPrivateKey(private_key);
      } else {
        close();
      }
    },
  });
  const form = useForm<{
    name: string;
    expires: ExpiresOptions;
    /** Seconds, as the select's string value. */
    device_key_max_age_secs: string;
    groups: string[];
    cidr_whitelist: string[];
    private_key: string;
  }>({
    mode: "uncontrolled",
    initialValues: {
      name: "",
      expires: "1 day",
      device_key_max_age_secs: "0",
      groups: [],
      cidr_whitelist: [],
      private_key: "",
    },
    validate: {
      name: labelError,
      private_key: onboardingPrivateKeyError,
    },
  });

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
              ...form,
              private_key: onboardingPrivateKeyValue(form.private_key),
              expires: expiresTimestamp(form.expires),
              device_key_max_age_secs: Number(form.device_key_max_age_secs),
              enabled: true,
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
        {...form.getInputProps("device_key_max_age_secs")}
        label="Device key max age"
        description="Devices onboarded with this key get this key max age."
        data={keyMaxAgeOptions()}
        allowDeselect={false}
        comboboxProps={{ withinPortal: false }}
        key={form.key("device_key_max_age_secs")}
      />
      <GroupMultiSelector
        {...form.getInputProps("groups")}
        label="Groups"
        comboboxProps={{ withinPortal: false }}
        key={form.key("groups")}
      />
      <CidrWhitelistInput
        {...form.getInputProps("cidr_whitelist")}
        label="Source IP whitelist"
        description="CIDR ranges or ips the key may onboard devices from; onboarded devices inherit it unless they declare their own. Empty allows all ips."
        key={form.key("cidr_whitelist")}
      />
      <PasswordInput
        {...form.getInputProps("private_key")}
        label="Pre-existing Key (Optional)"
        description="An Ed25519 private key as PKCS#8 (PEM or base64 DER), or exactly 32 raw bytes used as the key itself (not a key file's path). Empty: Core generates one."
        placeholder="Enter key"
        key={form.key("private_key")}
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
