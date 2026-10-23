import { describe, expect, it } from "vitest";
import {
  DISK_PATH_ADMIN,
  HOST_PATH_ADMIN,
  diskPathError,
  hostFileOption,
  hostPathDescription,
  hostSourceOption,
  isLocalEndpoint,
  localEndpointError,
} from "./host-paths";

describe("isLocalEndpoint", () => {
  it.each([
    "/srv/git",
    "file:///srv/git",
    "FILE:///srv/git",
    "./repos",
    "  /srv/git  ",
  ])("counts %j as a location on the Core host", (endpoint) => {
    expect(isLocalEndpoint(endpoint)).toBe(true);
  });

  // Cleartext http is refused by the server for everyone, so it is
  // not an admin question.
  it.each(["https://github.com", "HTTPS://github.com", "http://git.test", ""])(
    "does not count %j",
    (endpoint) => {
      expect(isLocalEndpoint(endpoint)).toBe(false);
    },
  );
});

describe("localEndpointError", () => {
  it("refuses a local endpoint from anyone but an admin", () => {
    expect(localEndpointError("/srv/git", false)).toMatch(/^Only an admin can/);
  });

  it("lets an admin use one", () => {
    expect(localEndpointError("/srv/git", true)).toBeNull();
  });

  it("lets anyone use an https endpoint", () => {
    expect(localEndpointError("https://github.com", false)).toBeNull();
  });
});

describe("diskPathError", () => {
  it("refuses an absolute path from anyone but an admin", () => {
    expect(diskPathError("/var/lib/cicada/disk.key", false)).toBe(
      DISK_PATH_ADMIN,
    );
  });

  it("lets anyone else name a file in the key directory, or none", () => {
    expect(diskPathError("prod.ec", false)).toBeNull();
    expect(diskPathError("team/prod.ec", false)).toBeNull();
    expect(diskPathError("", false)).toBeNull();
  });

  it("lets an admin use an absolute path", () => {
    expect(diskPathError("/var/lib/cicada/disk.key", true)).toBeNull();
  });
});

describe("hostPathDescription", () => {
  it("explains the disabled input to anyone but an admin", () => {
    expect(hostPathDescription("A file.", false)).toBe(
      `A file. ${HOST_PATH_ADMIN}`,
    );
  });

  it("leaves an admin's description alone", () => {
    expect(hostPathDescription("A file.", true)).toBe("A file.");
  });

  it("takes its own reason", () => {
    expect(hostPathDescription("A key file.", false, DISK_PATH_ADMIN)).toBe(
      `A key file. ${DISK_PATH_ADMIN}`,
    );
  });
});

describe("hostFileOption", () => {
  it("disables the file source for anyone but an admin", () => {
    expect(hostFileOption("File on Core Host", false)).toEqual({
      value: "File",
      label: "File on Core Host (admin only)",
      disabled: true,
    });
  });

  it("offers it to an admin", () => {
    expect(hostFileOption("File on Core Host", true)).toEqual({
      value: "File",
      label: "File on Core Host",
      disabled: false,
    });
  });
});

describe("hostSourceOption", () => {
  it("gates the workload identity like a credential file", () => {
    expect(hostSourceOption("Identity", "Workload Identity", false)).toEqual({
      value: "Identity",
      label: "Workload Identity (admin only)",
      disabled: true,
    });
    expect(hostSourceOption("Identity", "Workload Identity", true)).toEqual({
      value: "Identity",
      label: "Workload Identity",
      disabled: false,
    });
  });
});
