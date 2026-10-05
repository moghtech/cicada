import { checkRootKeys, rootKeyId } from "mogh_supporter";
import { describe, expect, it } from "vitest";
import { SUPPORTER_APP, SUPPORTER_ROOT_KEYS } from "./supporter";

// A throwaway Ed25519 public key (the example key of RFC 8410).
const PUBLIC = "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=";

describe("the supporter keys of this app", () => {
  it("are for cicada", () => {
    expect(SUPPORTER_APP).toBe("cicada");
  });

  it("are verified under valid root keys, never the fixture's test root", async () => {
    // Every entry is a key, listed once. Core's test compares the list
    // with its own.
    const ids = await checkRootKeys(SUPPORTER_ROOT_KEYS);
    expect(ids).toHaveLength(SUPPORTER_ROOT_KEYS.length);
    expect(Object.isFrozen(SUPPORTER_ROOT_KEYS)).toBe(true);
  });

  it("would be told about an entry which is no key", async () => {
    // The check works in this environment, also while the list is empty.
    await expect(checkRootKeys([PUBLIC])).resolves.toEqual([
      await rootKeyId(PUBLIC),
    ]);
    await expect(checkRootKeys([PUBLIC, "not a key"])).rejects.toThrow(
      /position 2 is not valid/,
    );
  });
});
