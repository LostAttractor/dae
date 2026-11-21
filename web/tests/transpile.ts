import { fileURLToPath } from "node:url";
import { build } from "esbuild";

export async function transpile(name: "api" | "certificate", format: "esm" | "cjs"): Promise<string> {
  const { outputFiles } = await build({
    entryPoints: [fileURLToPath(new URL(`../src/${name}.ts`, import.meta.url))],
    format, target: "es2022", bundle: format === "esm", write: false,
  });
  return outputFiles[0]!.text;
}
