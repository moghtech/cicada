import { credentialNameError, RevealOnce, useManageAuth } from "mogh_ui";
import CreateDraftPopover, {
  DraftFormHeader,
} from "@/components/create-draft-popover";
import { expiresTimestamp, restoredExpiresDraft } from "@/lib/expires";
import { useInvalidate } from "@/lib/hooks";
import { Button, Stack } from "@mantine/core";
import { useForm } from "@mantine/form";
import { notifications } from "@mantine/notifications";
import { Plus } from "lucide-react";
import { useState } from "react";
import { MoghAuth } from "cicada_client";
import {
  CREDENTIAL_BASICS,
  CREDENTIAL_EXPIRES_OPTIONS,
  CredentialBasicsFields,
  type CredentialBasics,
} from "../credential-fields";

/** Create an api key over the auth api. Core needs a recent login
 * for it (the auth api's reauthentication prompt otherwise: the
 * login page and back), so the form keeps its draft. */
export default function CreateApiKey() {
  return (
    <CreateDraftPopover
      label="Create Api Key"
      width={450}
      scroll={false}
      draftKey="create-api-key-draft-v1"
      emptyDraft={CREDENTIAL_BASICS}
    >
      {(props) => <CreateApiKeyForm {...props} />}
    </CreateDraftPopover>
  );
}

function CreateApiKeyForm({
  close,
  draft,
  setDraft,
}: {
  close: () => void;
  draft: CredentialBasics;
  setDraft: (draft: CredentialBasics) => void;
}) {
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
      setDraft(CREDENTIAL_BASICS);
      setCreated(response);
    },
  });
  const form = useForm<CredentialBasics>({
    mode: "uncontrolled",
    initialValues: restoredExpiresDraft(
      CREDENTIAL_BASICS,
      draft,
      CREDENTIAL_EXPIRES_OPTIONS,
    ),
    // The form passes its values second, where the name rule takes
    // its options.
    validate: { name: (name: string) => credentialNameError(name) },
    onValuesChange: setDraft,
  });
  const clear = () => {
    form.setValues(CREDENTIAL_BASICS);
    form.resetDirty(CREDENTIAL_BASICS);
    setDraft(CREDENTIAL_BASICS);
  };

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
      <DraftFormHeader title="New Api Key" onClear={clear} />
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
