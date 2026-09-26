import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import path from "node:path";
import { it } from "node:test";
import { fileURLToPath } from "node:url";

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));

it("relative imports in dist have a .js extension", () => {
  // The package is plain ESM (`"type": "module"`): node, and
  // TypeScript's node16 / nodenext resolution of the declarations,
  // don't resolve an extensionless relative import. tsc keeps the
  // specifiers of src as written, so they must end in .js there.
  const dist = path.join(root, "dist");
  for (const file of readdirSync(dist)) {
    const contents = readFileSync(path.join(dist, file), "utf8");
    for (const [, specifier] of contents.matchAll(
      /(?:from|import)\s*\(?\s*"(\.{1,2}\/[^"]*)"/g,
    )) {
      assert.ok(
        specifier.endsWith(".js"),
        `${file} imports "${specifier}" without the .js extension`,
      );
    }
  }
});
