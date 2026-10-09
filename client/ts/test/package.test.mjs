import assert from "node:assert/strict";
import { existsSync, readFileSync, readdirSync } from "node:fs";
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
  const files = readdirSync(dist).filter((file) => !file.endsWith(".map"));
  for (const file of files) {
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

it("the published package is dist and src, whose source maps resolve", () => {
  // Without "files", npm publishes the tests and the generator too.
  // Bundlers warn on a map whose sources they can't find, and editors
  // follow the declaration maps to the published src.
  const published = JSON.parse(
    readFileSync(path.join(root, "package.json"), "utf8"),
  ).files;
  assert.deepEqual(published, ["dist", "src"]);
  const dist = path.join(root, "dist");
  const maps = readdirSync(dist).filter((file) => file.endsWith(".map"));
  assert.ok(maps.includes("lib.js.map"), "build first (npm run build)");
  assert.ok(maps.includes("lib.d.ts.map"), "no declaration maps");
  for (const file of maps) {
    const map = JSON.parse(readFileSync(path.join(dist, file), "utf8"));
    map.sources.forEach((source, i) => {
      const resolved = path.resolve(dist, map.sourceRoot ?? "", source);
      const top = path.relative(root, resolved).split(path.sep)[0];
      assert.ok(
        published.includes(top) && existsSync(resolved),
        `${file} points to ${source}, which isn't published`,
      );
      if (file.endsWith(".js.map")) {
        assert.ok(map.sourcesContent?.[i], `${file} doesn't embed ${source}`);
      }
    });
  }
});
