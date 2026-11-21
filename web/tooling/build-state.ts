import { createHash } from "node:crypto";
import { existsSync, globSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";

const dist = resolve(process.argv[2]!);
if (existsSync(join(dist, ".git"))) process.exit(1);
const files = [
  "Makefile", "tsconfig.json", "tsconfig.build.json", "package.json", "../package.json",
  "../pnpm-lock.yaml", "../pnpm-workspace.yaml", "../node_modules/.modules.yaml",
  ...globSync(["*.ts", "tooling/**/*.ts"], { exclude: ["tooling/generate-api-types.ts"] }),
];
const state = createHash("sha256").update(JSON.stringify([dist, process.execPath, process.version]));
// Other assets can be imported by Vite. Track their timestamps without opening
// unrelated files a developer may keep beside the source.
for (const path of globSync("src/**/*", { exclude: ["src/public", "src/**/tsconfig.json"] }).sort()) {
  const stat = statSync(path, { bigint: true, throwIfNoEntry: false });
  if (!stat?.isFile()) continue;
  if (/\.(?:css|html|tsx?)$/.test(path)) files.push(path);
  else state.update(JSON.stringify([path, String(stat.mtimeNs), String(stat.size)]));
}
for (const entry of readdirSync(dist, { recursive: true, withFileTypes: true })) {
  if (entry.isDirectory()) continue;
  if (!entry.isFile()) process.exit(1);
  files.push(join(entry.parentPath, entry.name));
}
for (const path of files.sort()) {
  const bytes = readFileSync(path);
  state.update(JSON.stringify([path, bytes.length])).update(bytes);
}
console.log(state.digest("hex"));
