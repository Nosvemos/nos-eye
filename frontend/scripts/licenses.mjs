// Writes public/LICENSES.txt: the license of every package whose code or
// fonts can end up in the built web UI. Vite copies it into the build output.
import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

// fileURLToPath, not .pathname: a folder name with a space stays readable.
const root = fileURLToPath(new URL("..", import.meta.url));
const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));

/** Where Node would load a package from, looking in each folder above `from`. */
function locate(name, from) {
  for (let dir = from; ; dir = dirname(dir)) {
    const candidate = join(dir, "node_modules", name);
    if (existsSync(join(candidate, "package.json"))) return candidate;
    if (dirname(dir) === dir) throw new Error(`${name} is not installed`);
  }
}

// The runtime packages and everything they depend on: the bundler pulls code
// from the whole tree, not only from the packages package.json names.
const found = new Map();
function collect(name, from, deep) {
  const dir = locate(name, from);
  if (found.has(dir)) return;
  const meta = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
  found.set(dir, meta);
  if (deep) for (const dependency of Object.keys(meta.dependencies ?? {})) collect(dependency, dir, true);
}
for (const name of Object.keys(pkg.dependencies)) collect(name, root, true);
// Only the CSS of these two is compiled into the stylesheet, not their dependencies.
for (const name of ["tailwindcss", "tw-animate-css"]) collect(name, root, false);

// Packages that ship the same license text share one copy of it.
const texts = new Map();
for (const [dir, meta] of found) {
  const file = readdirSync(dir).find((f) => /^(licen[cs]e|copying)(\.(md|txt))?$/i.test(f));
  if (!file) throw new Error(`${meta.name} has no license file`);
  if (typeof meta.license !== "string") throw new Error(`${meta.name} does not name its license`);
  const text = readFileSync(join(dir, file), "utf8").replace(/\r\n/g, "\n").trim();
  const label = `${meta.name} ${meta.version} (${meta.license})`;
  texts.set(text, [...(texts.get(text) ?? []), label]);
}
const groups = [...texts].map(([text, labels]) => ({ text, labels: labels.sort() }));
groups.sort((a, b) => (a.labels[0] < b.labels[0] ? -1 : 1));

const parts = [
  "nos-eye web UI: third-party licenses",
  "",
  "The built files in this folder contain code or fonts from these packages:",
  "the packages the web UI uses and the packages those depend on. Packages",
  "that ship the same license text are listed together above one copy of it.",
  "",
];
for (const { text, labels } of groups) {
  parts.push("=".repeat(72), ...labels, "=".repeat(72), "", text, "");
}
writeFileSync(join(root, "public", "LICENSES.txt"), parts.join("\n"));
console.log(`LICENSES.txt: ${found.size} packages, ${groups.length} license texts`);
