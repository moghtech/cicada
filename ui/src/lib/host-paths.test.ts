import { describe, expect, it } from "vitest";
import {
  DISK_PATH_SUPER_ADMIN,
  HOST_PATH_SUPER_ADMIN,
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
  // not a super admin question.
  it.each(["https://github.com", "HTTPS://github.com", "http://git.test", ""])(
    "does not count %j",
    (endpoint) => {
      expect(isLocalEndpoint(endpoint)).toBe(false);
    },
  );
});

describe("localEndpointError", () => {
  it("refuses a local endpoint from a plain admin", () => {
    expect(localEndpointError("/srv/git", false)).toMatch(/super admin/);
  });

  it("lets a super admin use one", () => {
    expect(localEndpointError("/srv/git", true)).toBeNull();
  });

  it("lets anyone use an https endpoint", () => {
    expect(localEndpointError("https://github.com", false)).toBeNull();
  });
});

describe("diskPathError", () => {
  it("refuses an absolute path from a plain admin", () => {
    expect(diskPathError("/var/lib/cicada/disk.key", false)).toMatch(
      /super admin/,
    );
  });

  it("lets a plain admin name a file in the key directory, or none", () => {
    expect(diskPathError("prod.ec", false)).toBeNull();
    expect(diskPathError("team/prod.ec", false)).toBeNull();
    expect(diskPathError("", false)).toBeNull();
  });

  it("lets a super admin use an absolute path", () => {
    expect(diskPathError("/var/lib/cicada/disk.key", true)).toBeNull();
  });
});

describe("hostPathDescription", () => {
  it("explains the disabled input to a plain admin", () => {
    expect(hostPathDescription("A file.", false)).toBe(
      `A file. ${HOST_PATH_SUPER_ADMIN}`,
    );
  });

  it("leaves a super admin's description alone", () => {
    expect(hostPathDescription("A file.", true)).toBe("A file.");
  });

  it("takes its own reason", () => {
    expect(
      hostPathDescription("A key file.", false, DISK_PATH_SUPER_ADMIN),
    ).toBe(`A key file. ${DISK_PATH_SUPER_ADMIN}`);
  });
});

describe("hostFileOption", () => {
  it("disables the file source for a plain admin", () => {
    expect(hostFileOption("File on Core Host", false)).toEqual({
      value: "File",
      label: "File on Core Host (super admin only)",
      disabled: true,
    });
  });

  it("offers it to a super admin", () => {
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
      label: "Workload Identity (super admin only)",
      disabled: true,
    });
    expect(hostSourceOption("Identity", "Workload Identity", true)).toEqual({
      value: "Identity",
      label: "Workload Identity",
      disabled: false,
    });
  });
});
