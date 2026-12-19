// Writes public/LICENSES.txt: the license of every package whose code or
// fonts end up in the built web UI. Vite copies it into the build output.
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

// fileURLToPath, not .pathname: a folder name with a space stays readable.
const root = fileURLToPath(new URL("..", import.meta.url));
const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
// Runtime packages, plus the two whose CSS is compiled into the stylesheet.
const bundled = [...Object.keys(pkg.dependencies), "tailwindcss", "tw-animate-css"].sort();

const parts = [
  "nos-eye web UI: third-party licenses",
  "",
  "These packages are bundled into the built files in this folder.",
  "",
];
for (const name of bundled) {
  const dir = join(root, "node_modules", name);
  const meta = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
  const file = readdirSync(dir).find((f) => /^(licen[cs]e|copying)(\.(md|txt))?$/i.test(f));
  if (!file) throw new Error(`${name} has no license file`);
  parts.push("=".repeat(72), `${name} ${meta.version} (${meta.license})`, "=".repeat(72), "");
  parts.push(readFileSync(join(dir, file), "utf8").trim(), "");
}
writeFileSync(join(root, "public", "LICENSES.txt"), parts.join("\n"));
console.log(`LICENSES.txt: ${bundled.length} packages`);
