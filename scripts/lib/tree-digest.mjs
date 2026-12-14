// The digest of a directory tree, used to pin vendored fixtures.

import { createHash } from "node:crypto";
import { lstatSync, readdirSync, readFileSync } from "node:fs";
import path from "node:path";

function sha256File(file) {
  return createHash("sha256").update(readFileSync(file)).digest("hex");
}

/** The digest of a directory tree: every file's path and sha-256, in path order. */
export function treeDigest(dir) {
  const root = lstatSync(dir);
  if (root.isSymbolicLink() || !root.isDirectory()) throw new Error(`${dir} is not a directory`);
  const lines = [];
  const walk = relative => {
    for (const entry of readdirSync(path.join(dir, relative), { withFileTypes: true })) {
      const child = relative === "" ? entry.name : `${relative}/${entry.name}`;
      if (entry.isDirectory()) walk(child);
      else if (entry.isFile()) lines.push(`${child}\0${sha256File(path.join(dir, child))}\n`);
      else throw new Error(`${child} is neither a file nor a directory`);
    }
  };
  walk("");
  lines.sort();
  return createHash("sha256").update(lines.join("")).digest("hex");
}
