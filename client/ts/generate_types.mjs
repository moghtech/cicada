import { exec } from "child_process";
import { readFileSync, writeFileSync } from "fs";
import path from "path";
import { fileURLToPath } from "url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
// Paths are anchored on this file, so the script works from any cwd.
const repo_root = path.resolve(__dirname, "../..");
const types_path = path.join(__dirname, "src/types.ts");

console.log("generating typescript types...");

const gen_command = `RUST_BACKTRACE=1 typeshare . --lang=typescript --output-file=${JSON.stringify(types_path)}`;

exec(gen_command, { cwd: repo_root }, (error, _stdout, stderr) => {
  if (error) {
    console.error(stderr);
    console.error(error);
    // A failed generation must fail the calling script / CI step.
    process.exitCode = 1;
    return;
  }
  console.log("generated types using typeshare");
  fix_types();
  console.log("finished.");
});

// Types the api shares with mogh_auth_client: the configuration
// the login provider / trusted issuer records carry. typeshare only
// sees this repo, so they are aliased to the auth client's own
// definitions.
const MOGH_AUTH_TYPES = [
  "ExternalLoginProviderConfig",
  "TokenExchangeConfig",
  "TrustedIssuer",
];

function fix_types() {
  const contents = readFileSync(types_path);
  const fixed = contents
    .toString()
    // Apply fixes
    .replaceAll("IndexSet", "Array")
    .replaceAll("IndexMap", "Record");
  const aliases = [
    "",
    "// ===== Shared with mogh_auth_client (see generate_types.mjs) =====",
    "",
    'import type { Types as MoghAuthTypes } from "mogh_auth_client";',
    "",
    ...MOGH_AUTH_TYPES.map(
      (name) => `export type ${name} = MoghAuthTypes.${name};`,
    ),
    "",
  ].join("\n");
  writeFileSync(types_path, fixed + aliases);
}
