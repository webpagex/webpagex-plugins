#!/usr/bin/env node
// Checks every package's vendored copies against the digests it records, and
// optionally against a WebpageX core checkout.
//
// A package that vendors core files lists them in its UPSTREAM.json with the
// core commit and each file's sha-256, and may name fixture directories with
// the digest of each whole tree and the script that regenerates it from core.
// This script confirms that the vendored files and fixtures still match those
// digests. With --core, a git checkout of core, it also confirms that the
// recorded commit is in that checkout and holds the vendored bytes, that the
// checkout's current files still have the same bytes, and that each fixture
// regenerates identically, so a core change this repository has not taken up
// yet shows as drift.
//
// Usage: node scripts/check-upstream.mjs [--core <core-checkout>]
// Exit status: 0 when everything matches, 1 on drift, 2 on a usage error.

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, lstatSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import process from "node:process";

import { treeDigest } from "./lib/tree-digest.mjs";

const ROOT = path.resolve(import.meta.dirname, "..");

function usage(message) {
  process.stderr.write(`${message}\nUsage: node scripts/check-upstream.mjs [--core <core-checkout>]\n`);
  process.exit(2);
}

function parseArgs(argv) {
  let core = null;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--core") {
      if (argv[i + 1] === undefined || argv[i + 1].startsWith("--")) usage("--core needs a path");
      core = argv[(i += 1)];
    } else if (arg.startsWith("--core=")) {
      core = arg.slice("--core=".length);
      if (core === "") usage("--core needs a path");
    } else {
      usage(`unknown argument: ${arg}`);
    }
  }
  if (core !== null) {
    core = path.resolve(core);
    if (!existsSync(core) || !statSync(core).isDirectory()) usage(`core checkout not found: ${core}`);
  }
  return { core };
}

function sha256File(file) {
  return createHash("sha256").update(readFileSync(file)).digest("hex");
}

const HEX40 = /^[0-9a-f]{40}$/;
const HEX64 = /^[0-9a-f]{64}$/;

/** A plain relative path: no absolute start, and no empty, "." or ".." segment. */
function isInsidePath(relative) {
  return typeof relative === "string"
    && relative !== ""
    && !path.isAbsolute(relative)
    && relative.split(/[\\/]/).every(segment => segment !== "" && segment !== "." && segment !== "..");
}

/**
 * Why `relative` under `base` is not a real `kind` ("file" or "directory")
 * inside `base`, or null when it is: it must exist, must not be a symbolic
 * link, and must still be inside `base` once every link on the way is followed.
 */
function containedProblem(base, relative, kind) {
  const target = path.join(base, relative);
  let stat;
  try {
    stat = lstatSync(target);
  } catch (error) {
    return error.code === "ENOENT" || error.code === "ENOTDIR" ? "missing" : `cannot be read (${error.code ?? error.message})`;
  }
  if (stat.isSymbolicLink()) return "is a symbolic link";
  if (kind === "file" ? !stat.isFile() : !stat.isDirectory()) return `is not a ${kind}`;
  const inside = path.relative(realpathSync(base), realpathSync(target));
  if (inside === "" || inside === ".." || inside.startsWith(`..${path.sep}`) || path.isAbsolute(inside)) return "leads outside its directory";
  return null;
}

// The variables `git rev-parse --local-env-vars` lists, which choose or change
// the repository git reads, plus GIT_NAMESPACE.
const GIT_REPOSITORY_ENV = [
  "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_CONFIG", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT", "GIT_OBJECT_DIRECTORY",
  "GIT_DIR", "GIT_WORK_TREE", "GIT_IMPLICIT_WORK_TREE", "GIT_GRAFT_FILE", "GIT_INDEX_FILE", "GIT_NO_REPLACE_OBJECTS",
  "GIT_REPLACE_REF_BASE", "GIT_PREFIX", "GIT_SHALLOW_FILE", "GIT_COMMON_DIR", "GIT_NAMESPACE",
];

/**
 * git in `core`, with no repository chosen by the environment, no replace refs
 * changing what a commit holds, and bounds on time and output.
 */
function git(core, args, options = {}) {
  const env = { ...process.env };
  for (const name of GIT_REPOSITORY_ENV) delete env[name];
  return execFileSync("git", ["--no-replace-objects", "-C", core, ...args], { env, timeout: 30_000, maxBuffer: 64 * 1024 * 1024, ...options });
}

/** Problems with the shape of an UPSTREAM.json, so a lock that pins nothing cannot pass. */
function lockProblems(lock) {
  const problems = [];
  if (lock === null || typeof lock !== "object" || Array.isArray(lock)) return ["not a JSON object"];
  if (typeof lock.repository !== "string" || lock.repository === "") problems.push("repository is missing");
  if (typeof lock.commit !== "string" || !HEX40.test(lock.commit)) problems.push("commit is not a full 40-character commit id");
  const files = lock.files ?? [];
  const fixtures = lock.fixtures ?? [];
  if (!Array.isArray(files) || !Array.isArray(fixtures)) return [...problems, "files and fixtures must be arrays"];
  if (files.length === 0 && fixtures.length === 0) problems.push("it pins no files and no fixtures");
  files.forEach((file, index) => {
    if (!isInsidePath(file?.upstream) || !isInsidePath(file?.vendored) || !HEX64.test(file?.sha256 ?? "")) {
      problems.push(`files[${index}] needs relative upstream and vendored paths and a sha-256`);
    }
  });
  fixtures.forEach((fixture, index) => {
    if (!isInsidePath(fixture?.directory) || !isInsidePath(fixture?.generator) || !HEX64.test(fixture?.sha256 ?? "")) {
      problems.push(`fixtures[${index}] needs relative directory and generator paths and a sha-256`);
    }
  });
  return problems;
}

/** The sha-256 of `relative` as committed at `commit` in the core checkout, or null when it is not there. */
function sha256AtCommit(core, commit, relative) {
  try {
    const bytes = git(core, ["show", `${commit}:${relative}`], { stdio: ["ignore", "pipe", "ignore"] });
    return createHash("sha256").update(bytes).digest("hex");
  } catch {
    return null;
  }
}

/**
 * Why `core` cannot be used to check commits, or null when it can: git must
 * run, and `core` must be the root of its own git checkout, not a plain copy
 * inside some other repository.
 */
function coreGitProblem(core) {
  let toplevel;
  try {
    toplevel = git(core, ["rev-parse", "--show-toplevel"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
  } catch (error) {
    if (error.code === "ENOENT") return "git is not installed or not on PATH";
    if (error.code === "ETIMEDOUT") return "git did not answer in time";
    return `${core} is not a git checkout`;
  }
  return realpathSync(toplevel) === realpathSync(core) ? null : `${core} is not the root of a git checkout (its repository is ${toplevel})`;
}

/** The line of a failed generator's output that says what went wrong. */
function failureLine(error) {
  const output = String(error.stderr ?? "").trim() || String(error.message ?? "");
  const lines = output.split("\n").map(line => line.trim()).filter(Boolean);
  return lines.find(line => /^[A-Za-z]*Error\b/.test(line)) ?? lines[0] ?? "no output";
}

function hasCommit(core, commit) {
  try {
    git(core, ["cat-file", "-e", `${commit}^{commit}`], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

function main() {
  const { core } = parseArgs(process.argv.slice(2));
  const problems = [];
  const gitProblem = core ? coreGitProblem(core) : null;
  if (gitProblem) problems.push(`core: cannot check recorded commits: ${gitProblem}`);
  let files = 0;
  let fixtures = 0;
  for (const name of readdirSync(path.join(ROOT, "packages")).sort()) {
    const packageDir = path.join(ROOT, "packages", name);
    const entry = lstatSync(packageDir);
    if (entry.isSymbolicLink()) {
      problems.push(`${name}: is a symbolic link; a package must be a directory in this repository`);
      continue;
    }
    if (!entry.isDirectory()) continue;
    const lockPath = path.join(packageDir, "UPSTREAM.json");
    if (!existsSync(lockPath)) continue;
    let lock;
    try {
      lock = JSON.parse(readFileSync(lockPath, "utf8"));
    } catch (error) {
      problems.push(`${name}/UPSTREAM.json: invalid: ${error.message}`);
      continue;
    }
    const shape = lockProblems(lock);
    if (shape.length > 0) {
      for (const problem of shape) problems.push(`${name}/UPSTREAM.json: invalid: ${problem}`);
      continue;
    }
    const commitKnown = core && gitProblem === null ? hasCommit(core, lock.commit) : false;
    if (core && gitProblem === null && !commitKnown) problems.push(`${name}/UPSTREAM.json: commit ${lock.commit.slice(0, 12)} is not in the core checkout`);
    for (const file of lock.files ?? []) {
      files += 1;
      const vendored = path.join(packageDir, file.vendored);
      const vendoredProblem = containedProblem(packageDir, file.vendored, "file");
      if (vendoredProblem) problems.push(`${name}/${file.vendored}: ${vendoredProblem}`);
      else if (sha256File(vendored) !== file.sha256) problems.push(`${name}/${file.vendored}: differs from the sha-256 in UPSTREAM.json`);
      if (core) {
        const upstream = path.join(core, file.upstream);
        const upstreamProblem = containedProblem(core, file.upstream, "file");
        if (upstreamProblem === "missing") problems.push(`${name}/${file.vendored}: ${file.upstream} is missing in the core checkout`);
        else if (upstreamProblem) problems.push(`${name}/${file.vendored}: core's ${file.upstream} ${upstreamProblem}`);
        else if (sha256File(upstream) !== file.sha256) problems.push(`${name}/${file.vendored}: core's ${file.upstream} has changed since ${lock.commit.slice(0, 12)}`);
        if (commitKnown && sha256AtCommit(core, lock.commit, file.upstream) !== file.sha256) {
          problems.push(`${name}/${file.vendored}: core's ${file.upstream} at ${lock.commit.slice(0, 12)} is not the vendored copy`);
        }
      }
    }
    for (const fixture of lock.fixtures ?? []) {
      fixtures += 1;
      const directory = path.join(packageDir, fixture.directory);
      const directoryProblem = containedProblem(packageDir, fixture.directory, "directory");
      if (directoryProblem) problems.push(`${name}/${fixture.directory}: ${directoryProblem}`);
      else if (treeDigest(directory) !== fixture.sha256) problems.push(`${name}/${fixture.directory}: differs from the sha-256 in UPSTREAM.json`);
      const generatorProblem = containedProblem(packageDir, fixture.generator, "file");
      if (generatorProblem) {
        problems.push(`${name}/${fixture.generator}: ${generatorProblem}`);
        continue;
      }
      if (core) {
        const scratch = mkdtempSync(path.join(tmpdir(), "wpx-check-upstream-"));
        try {
          const output = path.join(scratch, "fixture");
          execFileSync(process.execPath, [path.join(packageDir, fixture.generator), core, output], { stdio: ["ignore", "ignore", "pipe"], timeout: 120_000, maxBuffer: 16 * 1024 * 1024 });
          if (!existsSync(output)) problems.push(`${name}/${fixture.directory}: core's writer produced no fixture`);
          else if (treeDigest(output) !== fixture.sha256) problems.push(`${name}/${fixture.directory}: core's writer no longer produces this fixture`);
        } catch (error) {
          problems.push(`${name}/${fixture.directory}: regenerating from core failed: ${failureLine(error)}`);
        } finally {
          rmSync(scratch, { recursive: true, force: true });
        }
      }
    }
  }
  if (problems.length > 0) {
    for (const problem of problems) process.stderr.write(`UPSTREAM_DRIFT ${problem}\n`);
    process.exit(1);
  }
  process.stdout.write(`UPSTREAM_OK files=${files} fixtures=${fixtures}${core ? " core=checked" : ""}\n`);
}

main();
