import { RevealOnce, useManageAuth } from "mogh_ui";
import { CreatePopover } from "@/components/create-draft-popover";
import { expiresTimestamp } from "@/lib/expires";
import { useInvalidate } from "@/lib/hooks";
import { Button, Stack } from "@mantine/core";
import { useForm } from "@mantine/form";
import { notifications } from "@mantine/notifications";
import { Plus } from "lucide-react";
import { useState } from "react";
import { MoghAuth } from "cicada_client";
import {
  CREDENTIAL_BASICS,
  CredentialBasicsFields,
  credentialNameError,
  type CredentialBasics,
} from "./credential-fields";

export default function CreateApiKey() {
  return (
    <CreatePopover label="Create Api Key" width={450} scroll={false}>
      {(close) => <CreateApiKeyForm close={close} />}
    </CreatePopover>
  );
}

function CreateApiKeyForm({ close }: { close: () => void }) {
  const inv = useInvalidate();
  const [created, setCreated] =
    useState<MoghAuth.Types.CreateApiKeyResponse | null>(null);
  // The secret lives on in `created` for the display only:
  // useManageAuth forgets a settled request, so the mutation (and the
  // query client's cache) let go of it at once.
  const { mutate, isPending } = useManageAuth("CreateApiKey", {
    onSuccess: (response) => {
      notifications.show({
        message: "Created api key.",
        color: "green",
      });
      // The dashboard counts api keys too.
      inv(["ListApiKeys"], ["GetCounts"]);
      setCreated(response);
    },
  });
  const form = useForm<CredentialBasics>({
    mode: "uncontrolled",
    initialValues: CREDENTIAL_BASICS,
    validate: { name: credentialNameError },
  });

  if (created) {
    return (
      <RevealOnce
        confirmSaved
        message="Save the api key and secret. The secret cannot be retrieved again later."
        values={[
          { label: "Key", value: created.key },
          { label: "Secret", value: created.secret },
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
          onSubmit={form.onSubmit(({ name, expires, cidr_whitelist }) =>
            mutate({
              name,
              expires: expiresTimestamp(expires),
              cidr_whitelist,
            }),
          )}
        />
      )}
    >
      <CredentialBasicsFields
        form={form}
        cidrDescription="CIDR ranges or ips the key is accepted from. Empty allows all ips."
      />
      <Button
        leftSection={<Plus size="1rem" />}
        type="submit"
        loading={isPending}
        disabled={!form.isValid()}
      >
        Create Api Key
      </Button>
    </Stack>
  );
}
