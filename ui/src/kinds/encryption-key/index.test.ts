import { Types } from "cicada_client";
import { describe, expect, it } from "vitest";
import {
  kindDescription,
  kindInitializable,
  MAX_PARTS,
  MIN_PARTS,
  partsError,
  partsShareCustodian,
} from ".";

const { Memory, Disk, Database, External, Split } = Types.EncryptionKeyKind;

describe("encryption key kinds", () => {
  it("describes every kind", () => {
    for (const kind of Object.values(Types.EncryptionKeyKind)) {
      expect(kindDescription(kind)).toMatch(/\w/);
    }
  });

  it("initializes the kinds whose state Core tracks", () => {
    expect(kindInitializable(Memory)).toBe(true);
    expect(kindInitializable(External)).toBe(true);
    // The combined key, an override: the parts load it otherwise.
    expect(kindInitializable(Split)).toBe(true);
    expect(kindInitializable(Disk)).toBe(false);
    expect(kindInitializable(Database)).toBe(false);
  });
});

describe("Split key parts", () => {
  const ids = (count: number) =>
    Array.from({ length: count }, (_, index) => `k${index}`);

  it("takes as many parts as Core does", () => {
    expect([MIN_PARTS, MAX_PARTS]).toEqual([2, 8]);
    expect(partsError(ids(0))).not.toBeNull();
    expect(partsError(ids(1))).not.toBeNull();
    expect(partsError(ids(2))).toBeNull();
    expect(partsError(ids(8))).toBeNull();
    expect(partsError(ids(9))).not.toBeNull();
  });

  it("tells parts sharing a custodian", () => {
    const part = (kind: Types.EncryptionKeyKind, provider?: string) => ({
      kind,
      provider,
    });
    // Independent: Memory keys, one Disk key, External keys on
    // different providers.
    expect(
      partsShareCustodian([
        part(Memory),
        part(Memory),
        part(Disk),
        part(External, "p1"),
        part(External, "p2"),
      ]),
    ).toBe(false);
    expect(partsShareCustodian([])).toBe(false);
    // Two parts on one provider.
    expect(
      partsShareCustodian([part(External, "p1"), part(External, "p1")]),
    ).toBe(true);
    // Two key files on Core's host.
    expect(partsShareCustodian([part(Disk), part(Disk)])).toBe(true);
    // A key on the database, beside the shares.
    expect(partsShareCustodian([part(Memory), part(Database)])).toBe(true);
  });
});
