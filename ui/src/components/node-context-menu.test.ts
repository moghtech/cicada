import { Types } from "cicada_client";
import { describe, expect, it } from "vitest";
import { copyName } from "./node-context-menu";

const node = (name: string, kind = Types.NodeKind.File) =>
  ({ name, kind }) as Types.NodeListItem;

describe("copyName", () => {
  it("names a copy before a file's extension", () => {
    expect(copyName(node("app.env"), [node("app.env")])).toBe("app (copy).env");
  });

  it("counts past the copies already there", () => {
    const siblings = [
      node("app.env"),
      node("app (copy).env"),
      node("app (copy 2).env"),
    ];
    expect(copyName(node("app.env"), siblings)).toBe("app (copy 3).env");
  });

  it("keeps a folder's dots and a dotfile's name whole", () => {
    expect(copyName(node("v1.2", Types.NodeKind.Folder), [])).toBe(
      "v1.2 (copy)",
    );
    expect(copyName(node(".env"), [])).toBe(".env (copy)");
  });
});
