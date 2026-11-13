import { Types } from "cicada_client";
import { describe, expect, it } from "vitest";
import { actorLink, targetLink } from "./log";

const target = (over: Partial<Types.LogTarget>) =>
  ({ kind: Types.LogTargetKind.Secret, ...over }) as Types.LogTarget;

describe("targetLink", () => {
  it("links a target by id to its page", () => {
    expect(targetLink(target({ id: "sec-1" }))).toBe("/secrets/sec-1");
    expect(
      targetLink(target({ kind: Types.LogTargetKind.Node, id: "node-1" })),
    ).toBe("/nodes/node-1");
    expect(
      targetLink(
        target({ kind: Types.LogTargetKind.LoginProvider, id: "loginprov_1" }),
      ),
    ).toBe("/login-providers/loginprov_1");
  });

  it("falls back where a target without an id still routes", () => {
    expect(
      targetLink(
        target({ kind: Types.LogTargetKind.Node, filesystem: "fs-1" }),
      ),
    ).toBe("/filesystems/fs-1");
    expect(
      targetLink(
        target({ kind: Types.LogTargetKind.Environment, name: "app/prod" }),
      ),
    ).toBe("/environments/app%2Fprod");
    expect(
      targetLink(
        target({ kind: Types.LogTargetKind.TrustedIssuer, name: "k8s" }),
      ),
    ).toBe("/settings/login");
    // A role by id has its page, one by name the Roles page.
    expect(
      targetLink(target({ kind: Types.LogTargetKind.Role, id: "role_1" })),
    ).toBe("/roles/role_1");
    expect(
      targetLink(target({ kind: Types.LogTargetKind.Role, name: "deployers" })),
    ).toBe("/roles");
    expect(targetLink(target({ name: "TOKEN" }))).toBeUndefined();
  });

  it("doesn't link what has no page", () => {
    for (const kind of [
      Types.LogTargetKind.ApiKey,
      Types.LogTargetKind.ApiToken,
      Types.LogTargetKind.SigningKey,
      Types.LogTargetKind.RecoveryKey,
    ]) {
      expect(targetLink(target({ kind, id: "x" }))).toBeUndefined();
    }
  });
});

describe("actorLink", () => {
  it("links users, devices and onboarding keys", () => {
    const actor = (kind: Types.ClientType) => ({ kind, id: "a", name: "n" });
    expect(actorLink(actor(Types.ClientType.User))).toBe("/users/a");
    expect(actorLink(actor(Types.ClientType.Device))).toBe("/devices/a");
    expect(actorLink(actor(Types.ClientType.OnboardingKey))).toBe(
      "/onboarding-keys/a",
    );
    expect(actorLink(actor(Types.ClientType.RecoveryKey))).toBeUndefined();
    expect(actorLink(actor(Types.ClientType.System))).toBeUndefined();
  });
});
