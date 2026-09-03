import { InfoRow } from "@/components/info-row";
import {
  MODE_DESCRIPTIONS,
  mappingPathInput,
  validateMappingPath,
} from "@/kinds/secret-provider";
import EnvironmentSelector from "@/components/environment-selector";
import SecretProviderSelector from "@/components/secret-provider-selector";
import {
  useInvalidate,
  useRead,
  useSetTitle,
  useUser,
  useWrite,
} from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import {
  Button,
  Group,
  NumberInput,
  Select,
  Stack,
  Text,
  TextInput,
} from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import {
  EntityHeader,
  EntityPage,
  fmtUpperCamelcase,
  PageGuard,
  Section,
} from "mogh_ui";
import { useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import ConfirmDelete from "@/components/confirm-delete";
import ResourceLink, { EnvironmentLink } from "@/components/resource-link";

export default function SecretMappingPage() {
  const { secretMapping: _secretMapping } = useParams() as {
    secretMapping: string;
  };

  const isAdmin = useUser().data?.admin ?? false;

  const inv = useInvalidate();
  const nav = useNavigate();

  const { data: mapping, isPending } = useRead("GetSecretMapping", {
    id: _secretMapping,
  });

  useSetTitle(mapping ? mapping.name + " | Mappings" : undefined);

  const invalidate = () =>
    inv(["ListSecretMappings"], ["GetSecretMapping"]);

  const { mutateAsync: updateMapping } = useWrite("UpdateSecretMapping", {
    onSuccess: () => {
      invalidate();
      notifications.show({
        message: "Saved changes to secret mapping.",
        color: "green",
      });
    },
  });

  const { mutate: test, isPending: testPending } = useWrite(
    "TestSecretMapping",
    {
      onSuccess: ({ names }) => {
        notifications.show({
          message:
            mapping?.mode === Types.SecretMappingMode.Map
              ? `Mapping is reachable, the map holds ${names.length} name${names.length === 1 ? "" : "s"}.`
              : "Mapping's provider is reachable and authenticated.",
          color: "green",
        });
      },
    },
  );

  const { mutateAsync: deleteMapping, isPending: deletePending } = useWrite(
    "DeleteSecretMapping",
    {
      onSuccess: () => {
        invalidate();
        notifications.show({
          message: "Deleted secret mapping.",
          color: "green",
        });
        nav("/secrets?tab=environments");
      },
    },
  );

  return (
    <PageGuard
      isPending={isPending}
      error={!mapping ? "Secret Mapping could not be found." : undefined}
    >
      {mapping && (
        <EntityPage
          title={mapping.name}
          backTo={`/environments/${mapping.environment}`}
        >
          <EntityHeader
            name={mapping.name}
            state="Secret Mapping"
            status={fmtUpperCamelcase(mapping.mode)}
            icon={ICONS.SecretMapping}
            intent="Good"
            onRename={
              isAdmin
                ? async (name) => await updateMapping({ id: mapping.id, name })
                : undefined
            }
            action={
              isAdmin && (
                <ConfirmDelete
                  entityType="Secret Mapping"
                  name={mapping.name}
                  note="The mapping is deleted immediately; its environment falls back to the remaining chain. This cannot be undone."
                  onConfirm={async () => deleteMapping({ id: mapping.id })}
                  loading={deletePending}
                  iconOnly
                />
              )
            }
          />

          <Config
            key={mapping.id}
            mapping={mapping}
            editable={isAdmin}
            onSave={async (update) =>
              await updateMapping({ id: mapping.id, ...update })
            }
            onTest={isAdmin ? () => test({ id: mapping.id }) : undefined}
            testPending={testPending}
          />
        </EntityPage>
      )}
    </PageGuard>
  );
}

/** The fields UpdateSecretMapping can change: only edited ones are
 * sent, so an untouched field stays as-is on the server. */
type ConfigUpdate = {
  environment?: string;
  provider?: string;
  position?: number;
  mode?: Types.SecretMappingMode;
  path?: string;
  /** Empty string clears back to the server's `value` default. */
  field?: string;
};

/** The mapping's resolution rule, editable for admins: the
 * environment it serves (and its place in that environment's
 * fallback chain), the provider it resolves through, and the
 * remote location (mode + path + field). */
function Config({
  mapping,
  editable,
  onSave,
  onTest,
  testPending,
}: {
  mapping: Types.SecretMappingRecord;
  editable: boolean;
  onSave: (update: ConfigUpdate) => Promise<unknown>;
  onTest?: () => void;
  testPending?: boolean;
}) {
  // Only edited fields live here; unedited ones read through to
  // the record. The record's id keys the state so it resets after
  // a save round-trips.
  const [edit, setEdit] = useState<ConfigUpdate>({});
  const [saving, setSaving] = useState(false);

  const environment = edit.environment ?? mapping.environment;
  const provider = edit.provider ?? mapping.provider;
  const position = edit.position ?? Number(mapping.position);
  const mode = edit.mode ?? mapping.mode;
  const path = edit.path ?? mapping.path;
  const field = edit.field ?? mapping.field ?? "";

  // The provider record's kind drives the path / field labels.
  const kind = useRead("GetSecretProvider", { id: provider }).data?.kind;
  const pathInput = mappingPathInput(kind, mode);
  const pathError = validateMappingPath(path, kind, mode);
  const showField =
    mode === Types.SecretMappingMode.Path &&
    (!kind || kind === Types.SecretProviderKind.Vault);

  const dirty = (Object.keys(edit) as (keyof ConfigUpdate)[]).some(
    (key) =>
      JSON.stringify(edit[key]) !==
      JSON.stringify(
        key === "field"
          ? (mapping.field ?? "")
          : key === "position"
            ? Number(mapping.position)
            : mapping[key],
      ),
  );

  return (
    <Section
      title="Configuration"
      icon={<ICONS.Config size="1.3rem" />}
      description="Which remote location on the provider serves the environment. Names interpolated with the environment resolve through its mapping chain in position order, unless a local secret matches first."
      actions={
        editable && (
          <>
            {onTest && (
              <Button
                leftSection={<ICONS.Search size="1rem" />}
                onClick={onTest}
                loading={testPending}
                variant="light"
              >
                Test Mapping
              </Button>
            )}
            <Button
              leftSection={<ICONS.Save size="1rem" />}
              disabled={!dirty || !!pathError}
              loading={saving}
              onClick={async () => {
                setSaving(true);
                try {
                  await onSave(edit);
                  setEdit({});
                } finally {
                  setSaving(false);
                }
              }}
            >
              Save
            </Button>
          </>
        )
      }
    >
      <Stack gap="md" maw={{ base: "100%", sm: 600 }}>
        {editable ? (
          <>
            <EnvironmentSelector
              label="Environment"
              selected={environment}
              onSelect={(environment) => setEdit({ ...edit, environment })}
              targetProps={{ variant: "default", w: "100%" }}
            />
            <NumberInput
              label="Position"
              description="The mapping's place in the environment's fallback chain: lower positions resolve first."
              min={0}
              value={position}
              onChange={(value) =>
                setEdit({ ...edit, position: Number(value) || 0 })
              }
            />
            <SecretProviderSelector
              label="Provider"
              selected={provider}
              onSelect={(provider) => setEdit({ ...edit, provider })}
              targetProps={{ variant: "default", w: "100%" }}
            />
            <Select
              value={mode}
              onChange={(value) =>
                value &&
                setEdit({ ...edit, mode: value as Types.SecretMappingMode })
              }
              label="Mode"
              description={MODE_DESCRIPTIONS[mode]}
              data={Object.values(Types.SecretMappingMode).map((value) => ({
                value,
                label: fmtUpperCamelcase(value),
              }))}
              allowDeselect={false}
            />
            <TextInput
              value={path}
              onChange={(e) =>
                setEdit({ ...edit, path: e.currentTarget.value })
              }
              withAsterisk={pathInput.required}
              label={pathInput.label}
              placeholder={pathInput.placeholder}
              description={pathInput.description}
              error={pathError}
            />
            {showField && (
              <TextInput
                value={field}
                onChange={(e) =>
                  setEdit({ ...edit, field: e.currentTarget.value })
                }
                label="Field (Optional)"
                placeholder="value"
                description="The key within each fetched KV secret holding the value. Empty: the `value` default."
              />
            )}
          </>
        ) : (
          <Stack gap="xs">
            <InfoRow label="Environment">
              <EnvironmentLink
                id={mapping.environment}
                name={mapping.environment_name}
              />
            </InfoRow>
            <InfoRow label="Position">
              {String(mapping.position)}
            </InfoRow>
            <InfoRow label="Provider">
              <ResourceLink type="SecretProvider" id={mapping.provider} />
            </InfoRow>
            <InfoRow label="Mode">
              <Group gap="md" wrap="nowrap" align="baseline">
                <Text>{fmtUpperCamelcase(mapping.mode)}</Text>
                <Text c="dimmed" size="sm">
                  {MODE_DESCRIPTIONS[mapping.mode]}
                </Text>
              </Group>
            </InfoRow>
            <InfoRow label={pathInput.label}>{mapping.path}</InfoRow>
            {kind === Types.SecretProviderKind.Vault &&
              mapping.mode === Types.SecretMappingMode.Path && (
                <InfoRow label="Field">{mapping.field || "value"}</InfoRow>
              )}
          </Stack>
        )}
        <Stack gap="xs">
          {editable && (
            <InfoRow label="Provider Page">
              <ResourceLink type="SecretProvider" id={mapping.provider} />
            </InfoRow>
          )}
          <InfoRow label="Created At">
            {new Date(mapping.created_at).toLocaleString()}
          </InfoRow>
          <InfoRow label="Updated At">
            {new Date(mapping.updated_at).toLocaleString()}
          </InfoRow>
        </Stack>
      </Stack>
    </Section>
  );
}
