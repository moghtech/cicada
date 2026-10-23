import { requestErrorMessage, useRead } from "@/lib/hooks";
import {
  Button,
  Center,
  Group,
  Loader,
  Modal,
  Stack,
  Text,
  useMatches,
} from "@mantine/core";
import { useDisclosure } from "@mantine/hooks";
import { ICONS } from "@/lib/icons";
import { MonacoEditor } from "mogh_ui";
import { Types } from "cicada_client";
import { has } from "@/lib/capabilities";

/** Display an environment's resolved .env file, as a device reads
 * it: its own secrets, the entries inherited from its ancestors
 * (annotated `# via environment '<path>'`) and its external
 * mappings'. View only: the local secrets are edited in the
 * secrets table (and its .env editor). Only offered when there is
 * more than the local secrets to show: a parent or a mapping. */
export default function FullEnvironmentModal({
  environment,
}: {
  environment: Types.EnvironmentRecord;
}) {
  const [opened, { open, close }] = useDisclosure(false);
  // The file shows the values: it takes `secret:read`.
  const read = has(environment, "secret:read");

  // A child always inherits (at least its ancestors' secrets), so
  // only a root asks whether it has any mappings.
  const mappings = useRead(
    "ListSecretMappings",
    { environment: environment.id, limit: 1 },
    { enabled: read && !environment.parent },
  ).data;

  const { data, isPending, error } = useRead(
    "GetEnvironmentEnvFile",
    { environments: [environment.id], local_only: false },
    { enabled: opened },
  );
  // Eg. a mapping in the chain failing to enumerate: not an empty
  // environment. (A failed refetch keeps the file already loaded.)
  const loadError = data === undefined ? error : null;

  const size = useMatches({ base: "xl", lg: "800px" });

  if (!read || (!environment.parent && !mappings?.length)) {
    return null;
  }

  return (
    <>
      <Modal
        opened={opened}
        onClose={close}
        title={
          <Group align="center">
            <Text fz="lg">Full environment</Text>
            <Text fz="md" c="dimmed">
              View only
            </Text>
          </Group>
        }
        size={size}
      >
        {isPending ? (
          <Center py="xl">
            <Loader />
          </Center>
        ) : (
          <Stack>
            <Text c="dimmed" fz="sm">
              Includes this environment's own secrets, plus the entries
              inherited from its ancestor environments and external mappings.
            </Text>
            {loadError ? (
              <Text c="red" fz="sm">
                {requestErrorMessage(
                  loadError,
                  "Failed to load the full environment.",
                )}
              </Text>
            ) : (
              <MonacoEditor
                language="key_value"
                value={data?.env_file ?? ""}
                readOnly
              />
            )}
          </Stack>
        )}
      </Modal>

      <Group mt="md">
        <Button leftSection={<ICONS.View size="1rem" />} onClick={open}>
          View full environment
        </Button>
      </Group>
    </>
  );
}
