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

function fix_types() {
  const contents = readFileSync(types_path);
  const fixed = contents
    .toString()
    // Apply fixes
    .replaceAll("IndexSet", "Array")
    .replaceAll("IndexMap", "Record");
  writeFileSync(types_path, fixed);
}
