import { lazy } from "react";
import {
  BrowserRouter,
  Navigate,
  Outlet,
  Route,
  Routes,
  useLocation,
} from "react-router-dom";
import { App } from "@/app";
import { useUser } from "./lib/hooks";
import { Center, Loader } from "@mantine/core";
import { MoghAuth } from "cicada_client";
import { useAuthState } from "mogh_ui";

// Lazy import pages
const Login = lazy(() => import("@/pages/login"));
const Profile = lazy(() => import("@/pages/profile"));
const Home = lazy(() => import("@/pages/home"));
const Access = lazy(() => import("@/pages/access"));
const Device = lazy(() => import("@/pages/device"));
const OnboardingKey = lazy(() => import("@/pages/onboarding-key"));
const Filesystems = lazy(() => import("@/pages/filesystems"));
const Node = lazy(() => import("@/pages/node"));
const Checkpoint = lazy(() => import("@/pages/checkpoint"));
const Secrets = lazy(() => import("@/pages/secrets"));
const Secret = lazy(() => import("@/pages/secret"));
const SecretProviders = lazy(() => import("@/pages/secret-providers"));
const FilesystemProviders = lazy(
  () => import("@/pages/filesystem-providers"),
);
const FilesystemProvider = lazy(() => import("@/pages/filesystem-provider"));
const SecretProvider = lazy(() => import("@/pages/secret-provider"));
const EncryptionKeys = lazy(() => import("@/pages/encryption-keys"));
const EncryptionKey = lazy(() => import("@/pages/encryption-key"));
const UserDisabled = lazy(() => import("@/pages/user-disabled"));
const Archive = lazy(() => import("@/pages/archive"));
const Logs = lazy(() => import("@/pages/logs"));

export const Router = () => {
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
            <Route path="checkpoints/:checkpoint" element={<Checkpoint />} />
            <Route path="profile" element={<Profile />} />
            <Route path="access" element={<Access />} />
            <Route path="devices/:device" element={<Device />} />
            <Route
              path="onboarding-keys/:onboardingKey"
              element={<OnboardingKey />}
            />
            <Route path="encryption-keys" element={<EncryptionKeys />} />
            <Route
              path="encryption-keys/:encryptionKey"
              element={<EncryptionKey />}
            />
            <Route path="secrets" element={<Secrets />} />
            <Route path="secret-providers" element={<SecretProviders />} />
            <Route
              path="secret-providers/:secretProvider"
              element={<SecretProvider />}
            />
            <Route
              path="filesystem-providers"
              element={<FilesystemProviders />}
            />
            <Route
              path="filesystem-providers/:filesystemProvider"
              element={<FilesystemProvider />}
            />
            <Route path="archive" element={<Archive />} />
            <Route path="logs" element={<Logs />} />
            <Route path="secrets/:secret" element={<Secret />} />
          </Route>
        </Route>
      </Routes>
    </BrowserRouter>
  );
};

const RequireAuth = () => {
  const { data: user, error } = useUser();
  const location = useLocation();

  if (
    (error as { error?: TypeError } | undefined)?.error?.message?.startsWith(
      "NetworkError",
    )
  ) {
    // Will just show the spinner without navigate to login,
    // which won't help because its not a login issue.
    return (
      <Center mt="30vh">
        <Loader size="xl" />
      </Center>
    );
  }

  if (!MoghAuth.LOGIN_TOKENS.jwt() || error) {
    if (location.pathname === "/") {
      return <Navigate to="/login" replace />;
    }
    const backto = encodeURIComponent(location.pathname + location.search);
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
