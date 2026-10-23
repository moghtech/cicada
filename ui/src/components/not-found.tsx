import { Anchor, Center, Stack, Text } from "@mantine/core";
import { Link } from "react-router-dom";

/** The 404 page: unknown routes, and pages opened by a client
 * lacking what they take (a capability, or an admin). */
export default function NotFound() {
  return (
    <Center mt="20vh">
      <Stack align="center" gap="xs">
        <Text fz="h2">404: Page not found</Text>
        <Anchor component={Link} to="/">
          Back to Home
        </Anchor>
      </Stack>
    </Center>
  );
}
