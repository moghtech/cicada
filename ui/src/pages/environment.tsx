import {
  impliedGroupAccessSubjects,
  useImpliedGroupAccess,
  useInvalidate,
  useRead,
  useSetTitle,
  useUser,
  useWrite,
} from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { environmentHref, isInSubtree, splitPath } from "@/lib/environment";
import { validateEnvironmentName } from "@/lib/names";
import { checkedRename } from "@/lib/rename";
import { Badge, Button, Group, Stack, Text } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { useQueryClient } from "@tanstack/react-query";
import { Types } from "cicada_client";
import {
  DataTable,
  EntityHeader,
  EntityPage,
  PageBreadcrumbs,
  PageGuard,
  Section,
  InfoRow,
} from "mogh_ui";
import { useNavigate, useParams } from "react-router-dom";
import ConfirmDelete from "@/components/confirm-delete";
import ResourceSelector from "@/components/resource-selector";
import ResourceLink, { EnvironmentLink } from "@/components/resource-link";
import EnvironmentPath from "@/components/environment-path";
import FullEnvironmentModal from "@/components/full-environment-modal";
import DescriptionInput from "@/components/description-input";
import LogsSection from "@/components/logs-table";
import CreateEnvironment from "@/create/environment";
import { ListToolbar, useEntityList } from "@/components/entity-list";
import SecretsTable from "@/pages/environments/secrets";
import {
  ENVIRONMENT_ARCHIVE_NOTE,
  ENVIRONMENT_NOUN,
  environmentColumns,
} from "@/pages/environments/environments";
import SecretMappingsTable from "@/pages/environments/mappings";
import { useEffect, useMemo, useState } from "react";

/** The environment's path (a root's path is its name). */
const pathOf = (environment: Types.EnvironmentRecord) =>
  environment.path ?? environment.name;

export default function EnvironmentPage() {
  const { environment: _environment } = useParams() as {
    environment: string;
  };

  const isAdmin = useUser().data?.admin ?? false;

  const inv = useInvalidate();
  const nav = useNavigate();
  const qc = useQueryClient();

  const { data: environment, isPending } = useRead("GetEnvironment", {
    environment: _environment,
  });

  // A page opened by path (an ancestor breadcrumb, a log, a device
  // mount) moves onto the id: a rename or move (made here or by
  // anyone else) changes the path, which then no longer reads, so
  // the page would keep showing the record as it was. The record
  // seeds the id's read, so the page does not reload.
  useEffect(() => {
    if (environment && _environment !== environment.id) {
      qc.setQueryData(
        ["GetEnvironment", { environment: environment.id }],
        environment,
      );
      nav(environmentHref(environment.id), { replace: true });
    }
  }, [environment?.id, _environment]);

  const path = environment ? pathOf(environment) : undefined;
  useSetTitle(path ? path + " | Environment" : undefined);
  const ancestors = path ? splitPath(path).ancestors : [];

  const invalidate = () =>
    inv(
      ["ListEnvironments"],
      ["GetEnvironment"],
      ["ListSecrets"],
      // A rename or move changes the paths the derived
      // `environment_name(s)` strings of these carry.
      ["ListSecretMappings"],
      ["ListPolicies"],
    );

  const { mutateAsync: updateEnvironment, isPending: updatePending } = useWrite(
    "UpdateEnvironment",
    {
      onSuccess: () => {
        invalidate();
        notifications.show({
          message: "Saved changes to environment.",
          color: "green",
        });
      },
    },
  );

  const { mutateAsync: deleteEnvironment, isPending: deletePending } = useWrite(
    "DeleteEnvironment",
    {
      onSuccess: () => {
        invalidate();
        notifications.show({
          // An active environment moves to the Archive; deleting an
          // archived one (an admin's, from the Archive) is for good.
          message: environment?.archived
            ? "Permanently deleted environment."
            : "Moved environment to the Archive.",
          color: "green",
        });
        nav("/environments");
      },
    },
  );

  const unrotated = Number(environment?.unrotated_secrets ?? 0);

  return (
    <PageGuard
      isPending={isPending}
      error={!environment ? "Environment could not be found." : undefined}
    >
      {environment && (
        <EntityPage
          title={pathOf(environment)}
          backTo="/environments"
          breadcrumbs={
            ancestors.length > 0 && (
              <PageBreadcrumbs
                items={[
                  ...ancestors.map((name, i) => ({
                    label: name,
                    // The direct parent by the id on the record, the
                    // ancestors above it by their path (the page reads
                    // either).
                    to: environmentHref(
                      i === ancestors.length - 1 && environment.parent
                        ? environment.parent
                        : ancestors.slice(0, i + 1).join("/"),
                    ),
                  })),
                  { label: environment.name },
                ]}
              />
            )
          }
        >
          <EntityHeader
            // The leaf name: it is what a rename edits (Core refuses
            // a `/` in a name). The full path is the status line.
            name={environment.name}
            state="Environment"
            status={
              environment.parent ? (
                <EnvironmentPath
                  path={pathOf(environment)}
                  tt="none"
                  c="var(--mantine-color-text)"
                />
              ) : undefined
            }
            icon={ICONS.Environment}
            intent={unrotated > 0 ? "Critical" : "Good"}
            onRename={
              isAdmin
                ? checkedRename(validateEnvironmentName, (name) =>
                    updateEnvironment({ id: environment.id, name }),
                  )
                : undefined
            }
            action={
              isAdmin && (
                <ConfirmDelete
                  entityType="Environment"
                  name={pathOf(environment)}
                  action={
                    environment.archived ? "Permanently Delete" : undefined
                  }
                  note={
                    environment.archived
                      ? "The environment, its secrets and its mappings are deleted for good."
                      : "The environment moves to the Archive, where it can be restored or permanently deleted. While archived it stops resolving; its secrets stay put. Deleting is refused while the environment has active child environments: archive or move them first."
                  }
                  onConfirm={async () =>
                    deleteEnvironment({ id: environment.id })
                  }
                  loading={deletePending}
                  iconOnly
                />
              )
            }
          />

          <FullEnvironmentModal environment={environment} />

          <Section
            title="Secrets"
            icon={<ICONS.Secret size="1.3rem" />}
            description="The local secrets in the environment. Interpolation resolves them first, before the external secret mapping chain below."
            mt="md"
          >
            <SecretsTable
              environment={environment.id}
              write={environment.write ?? false}
            />
          </Section>

          <Section
            title="External Mappings"
            icon={<ICONS.SecretMapping size="1.3rem" />}
            description="External sources for the environment. Secrets not defined locally fall through to the external mappings. The first mapping holding a matching secret name wins."
            mt="md"
          >
            {/* Shift+N belongs to the secrets table's create above:
                the page's other create buttons leave it alone. */}
            <SecretMappingsTable
              environment={environment.id}
              disableCreateShortcut
            />
          </Section>

          <ChildrenSection environment={environment} />

          <Config
            // The drafts belong to the environment they were chosen
            // on: moving to another environment's page (which reuses
            // this element) starts from its own record.
            key={environment.id}
            environment={environment}
            editable={isAdmin}
            onSave={async (update) =>
              await updateEnvironment({ id: environment.id, ...update })
            }
            saving={updatePending}
          />

          <LogsSection lock={{ target: environment.id }} mt="md" />
        </EntityPage>
      )}
    </PageGuard>
  );
}

/** The environments nested directly under this one: the filter is
 * fixed to the parent, and creates are locked under it. */
function ChildrenSection({
  environment,
}: {
  environment: Types.EnvironmentRecord;
}) {
  const isAdmin = useUser().data?.admin ?? false;
  const impliedSubjects = impliedGroupAccessSubjects(useImpliedGroupAccess());

  const list = useEntityList({
    list: "ListEnvironments",
    params: { parent: environment.id },
    tableKey: "environment-children-table-v1",
    sortKeys: Object.values(Types.EnvironmentSortBy),
    deps: [environment.id],
    batchDelete: "BatchDeleteEnvironments",
    noun: ENVIRONMENT_NOUN,
    archives: true,
    invalidate: ["ListSecrets"],
  });
  const { table } = list;

  // Memoized on the (debounced) query result: search keystrokes
  // re-render the page, but the table only re-renders when its
  // rows or selection change.
  const Table = useMemo(
    () => (
      <DataTable
        {...table}
        // All rows are direct children, so the path order the name
        // sorts by is their name order.
        columns={environmentColumns()}
      />
    ),
    [table],
  );

  return (
    <Section
      title="Children"
      icon={<ICONS.Environment size="1.3rem" />}
      description={
        `Environments nested under this one, at ${pathOf(environment)}/<name>. A child inherits this environment's secrets and mappings beneath its own. ` +
        (impliedSubjects
          ? `Policies granting this environment do not reach its children, nor does the group ${pathOf(environment)}: grant them separately. ${impliedSubjects} in the group named like a child's path read it without a policy.`
          : "Policies granting this environment do not reach its children: grant them separately.")
      }
      mt="md"
      isPending={list.isPending}
    >
      <ListToolbar
        list={list}
        create={
          isAdmin && (
            <CreateEnvironment
              parent={environment.id}
              disableKeyboardShortcut
            />
          )
        }
        canDelete={isAdmin}
        // Leaf names repeat across the tree: list full paths.
        deleteLabel={(child) => <EnvironmentPath path={pathOf(child)} />}
        deleteNote={ENVIRONMENT_ARCHIVE_NOTE}
      />
      {Table}
    </Section>
  );
}

/** The environment-wide configuration: the description, the parent
 * the environment inherits from, and the encryption key every secret
 * in the environment encrypts under. */
function Config({
  environment,
  editable,
  onSave,
  saving,
}: {
  environment: Types.EnvironmentRecord;
  editable: boolean;
  onSave: (update: {
    parent?: string;
    description?: string;
    encryption_key?: string;
  }) => Promise<unknown>;
  saving: boolean;
}) {
  const impliedSubjects = impliedGroupAccessSubjects(useImpliedGroupAccess());
  const [newParent, setNewParent] = useState<string>();
  const [newKey, setNewKey] = useState<string>();
  const unrotated = Number(environment.unrotated_secrets ?? 0);
  // The root is `""`, on the record (no parent) as in the update
  // (move to the root).
  const currentParent = environment.parent ?? "";
  const parentChanged = newParent !== undefined && newParent !== currentParent;
  const path = pathOf(environment);
  // Known from the path: no read, which a client granted only this
  // environment (not its parent) would be refused.
  const parentPath = splitPath(path).ancestors.join("/");
  // A change to the record (a save here, or anyone else's) ends the
  // draft, so the selector follows the record again. A failed save
  // leaves the record, and so the draft, as it was.
  useEffect(() => setNewParent(undefined), [currentParent]);
  useEffect(() => setNewKey(undefined), [environment.encryption_key]);
  // A failed save has been notified (useWrite): nothing to rethrow.
  const save = (update: Parameters<typeof onSave>[0]) =>
    onSave(update).catch(() => {});
  return (
    <Section
      title="Configuration"
      icon={<ICONS.Config size="1.3rem" />}
      description={
        "The environment's description, the parent environment this one inherits from (moving it moves its whole subtree, and changes every path in it), and the encryption key every local secret encrypts under (changing it rotates all secrets onto the new key)." +
        (impliedSubjects
          ? ` ${impliedSubjects} in the group named like an environment's path read it without a policy, so a rename or move changes which groups read this environment and its descendants.`
          : "")
      }
      mt="md"
    >
      <Stack gap="md">
        <InfoRow label="Description" align="center">
          <DescriptionInput
            description={environment.description}
            editable={editable}
            onSave={(description) => onSave({ description })}
            saving={saving}
          />
        </InfoRow>
        <InfoRow label="Parent" align="center">
          {editable ? (
            <Group>
              <ResourceSelector
                type="Environment"
                selected={newParent ?? currentParent}
                onSelect={setNewParent}
                // Under itself or one of its descendants (which Core
                // refuses) is no place for it.
                excludeId={environment.id}
                filter={(option) =>
                  !isInSubtree(
                    (option as Types.EnvironmentRecord).path ?? option.name,
                    path,
                  )
                }
                clearable
                placeholder="Root (no parent)"
                targetProps={{
                  w: { base: "100%", xs: 260 },
                  loading: saving,
                }}
              />
              <Button
                leftSection={<ICONS.Save size="1rem" />}
                disabled={!parentChanged}
                onClick={() => parentChanged && save({ parent: newParent })}
              >
                Save
              </Button>
            </Group>
          ) : currentParent ? (
            <EnvironmentLink
              id={currentParent}
              path={parentPath || undefined}
            />
          ) : (
            <Text c="dimmed">Root (no parent)</Text>
          )}
        </InfoRow>
        <InfoRow label="Encryption Key" align="center">
          <Group align="center" gap="md" wrap="wrap">
            {editable ? (
              <Group>
                <ResourceSelector
                  type="EncryptionKey"
                  selected={newKey ?? environment.encryption_key}
                  onSelect={setNewKey}
                  targetProps={{
                    w: { base: "100%", xs: 260 },
                    loading: saving,
                  }}
                />
                <Button
                  leftSection={<ICONS.Save size="1rem" />}
                  disabled={!newKey || newKey === environment.encryption_key}
                  onClick={() =>
                    newKey &&
                    newKey !== environment.encryption_key &&
                    save({ encryption_key: newKey })
                  }
                >
                  Save
                </Button>
              </Group>
            ) : (
              environment.encryption_key && (
                <ResourceLink
                  type="EncryptionKey"
                  id={environment.encryption_key}
                />
              )
            )}
            {unrotated > 0 && (
              <Group gap="xs">
                <Badge color="yellow" variant="light">
                  {unrotated} unrotated secret{unrotated === 1 ? "" : "s"}
                </Badge>
                {editable && environment.encryption_key && (
                  <Button
                    variant="light"
                    color="yellow"
                    loading={saving}
                    onClick={() =>
                      save({
                        encryption_key: environment.encryption_key!,
                      })
                    }
                  >
                    Finish rotation
                  </Button>
                )}
              </Group>
            )}
          </Group>
        </InfoRow>
      </Stack>
    </Section>
  );
}
