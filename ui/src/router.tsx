import { lazy } from "react";
import {
  BrowserRouter,
  Link,
  Navigate,
  Outlet,
  Route,
  Routes,
  useLocation,
} from "react-router-dom";
import { App } from "@/app";
import {
  sendableJwt,
  useJwt,
  useResetOnUserChange,
  useUser,
  type RequestError,
} from "./lib/hooks";
import { Anchor, Center, Loader, Stack, Text } from "@mantine/core";
import { useAuthState } from "mogh_ui";

// Lazy import pages
const Login = lazy(() => import("@/pages/login"));
const Profile = lazy(() => import("@/pages/profile"));
const Home = lazy(() => import("@/pages/home"));
const Access = lazy(() => import("@/pages/access"));
const User = lazy(() => import("@/pages/user"));
const Device = lazy(() => import("@/pages/device"));
const Policy = lazy(() => import("@/pages/policy"));
const OnboardingKey = lazy(() => import("@/pages/onboarding-key"));
const Filesystems = lazy(() => import("@/pages/filesystems"));
const Node = lazy(() => import("@/pages/node"));
const NodeRedirect = lazy(() => import("@/pages/node/redirect"));
const Checkpoint = lazy(() => import("@/pages/checkpoint"));
const Environments = lazy(() => import("@/pages/environments"));
const Environment = lazy(() => import("@/pages/environment"));
const Secret = lazy(() => import("@/pages/secret"));
const SecretProvider = lazy(() => import("@/pages/secret-provider"));
const SecretMapping = lazy(() => import("@/pages/secret-mapping"));
const FilesystemProvider = lazy(() => import("@/pages/filesystem-provider"));
const Encryption = lazy(() => import("@/pages/encryption"));
const EncryptionKey = lazy(() => import("@/pages/encryption-key"));
const KeyProvider = lazy(() => import("@/pages/key-provider"));
const LoginProvider = lazy(() => import("@/pages/login-provider"));
const TrustedIssuer = lazy(() => import("@/pages/trusted-issuer"));
const UserDisabled = lazy(() => import("@/pages/user-disabled"));
const Archive = lazy(() => import("@/pages/archive"));

export const Router = () => {
  // Drop the signed out user's cached data (also on a sign out in
  // another tab).
  useResetOnUserChange();
  // Handle exchange token loop to avoid showing login flash
  const { jwt_redeem_ready, passkey_pending, totp } = useAuthState();

  if (jwt_redeem_ready) {
    return (
      <Center mt="30vh">
        <Loader size="xl" />
      </Center>
    );
  }

  if (passkey_pending || totp) {
    return <Login passkeyIsPending={passkey_pending} totpIsPending={totp} />;
  }

  return (
    <BrowserRouter>
      <Routes>
        <Route path="login" element={<Login />} />
        <Route element={<RequireAuth />}>
          <Route path="/" element={<App />}>
            <Route path="" element={<Home />} />
            <Route path="filesystems" element={<Filesystems />} />
            <Route path="filesystems/:filesystem" element={<Node />} />
            <Route path="filesystems/:filesystem/:inode" element={<Node />} />
            <Route path="nodes/:node" element={<NodeRedirect />} />
            <Route
              path="filesystem-providers/:filesystemProvider"
              element={<FilesystemProvider />}
            />
            <Route path="environments" element={<Environments />} />
            <Route path="environments/:environment" element={<Environment />} />
            <Route path="secrets/:secret" element={<Secret />} />
            <Route
              path="secret-providers/:secretProvider"
              element={<SecretProvider />}
            />
            <Route
              path="secret-mappings/:secretMapping"
              element={<SecretMapping />}
            />
            <Route path="checkpoints/:checkpoint" element={<Checkpoint />} />
            <Route path="profile" element={<Profile />} />
            <Route path="access" element={<Access />} />
            <Route
              path="login-providers/:loginProvider"
              element={<LoginProvider />}
            />
            <Route
              path="trusted-issuers/:trustedIssuer"
              element={<TrustedIssuer />}
            />
            <Route path="users/:user" element={<User />} />
            <Route path="devices/:device" element={<Device />} />
            <Route path="policies/:policy" element={<Policy />} />
            <Route
              path="onboarding-keys/:onboardingKey"
              element={<OnboardingKey />}
            />
            <Route path="encryption-keys" element={<Encryption />} />
            <Route
              path="encryption-keys/:encryptionKey"
              element={<EncryptionKey />}
            />
            <Route
              path="key-providers/:keyProvider"
              element={<KeyProvider />}
            />
            <Route path="archive" element={<Archive />} />
            <Route path="*" element={<NotFound />} />
          </Route>
        </Route>
      </Routes>
    </BrowserRouter>
  );
};

const NotFound = () => (
  <Center mt="20vh">
    <Stack align="center" gap="xs">
      <Text fz="h2">404: Page not found</Text>
      <Anchor component={Link} to="/">
        Back to Home
      </Anchor>
    </Stack>
  </Center>
);

const RequireAuth = () => {
  const { data: user, error } = useUser();
  // Reactive: a sign out in another tab leaves at once.
  const jwt = useJwt();
  const location = useLocation();

  // Transport failures are marked status 1 by the client (the
  // browser's fetch error message is not portable).
  if ((error as RequestError | null)?.status === 1) {
    // Will just show the spinner without navigate to login,
    // which won't help because its not a login issue.
    return (
      <Center mt="30vh">
        <Loader size="xl" />
      </Center>
    );
  }

  // A token Core refused isn't sent again (see `useUser`).
  if (!sendableJwt(jwt) || error) {
    if (location.pathname === "/") {
      return <Navigate to="/login" replace />;
    }
    // Whole, fragment included, like mogh_ui keeps it through the
    // external login and second factor.
    const backto = encodeURIComponent(
      location.pathname + location.search + location.hash,
    );
    return <Navigate to={`/login?backto=${backto}`} replace />;
  }

  if (!user) {
    return (
      <Center>
        <Loader size="xl" />
      </Center>
    );
  }

  if (!user.enabled) return <UserDisabled />;

  return <Outlet />;
};
