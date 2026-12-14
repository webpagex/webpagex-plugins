#!/usr/bin/env node
// Offline, zero-credential validator for Client Skill source trees prior to
// core catalog packing and signing (ADR-0055, ADR-0059).

import { lstatSync, opendirSync, realpathSync } from "node:fs";
import path from "node:path";
import process from "node:process";
import {
  ContractError,
  SKILL_BUNDLE_LIMITS,
  SKILL_MANIFEST_RELATIVE_PATH,
  compareCodePoints,
  isCliEntrypoint,
  isNormalizedPayloadPath,
  normalizeCollisionKey,
  parseFlags,
  readCustodyFile,
  refuse,
  validateSkillManifest,
} from "./lib/wpx-contracts.mjs";

const DEFAULT_SKILLS_ROOT = path.resolve(import.meta.dirname, "..", "skills");
const UTF8_FATAL = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

const SECRET_TEXT_PATTERNS = [
  /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----/,
  /(?<![A-Za-z0-9_-])v1\.[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\.[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])/,
  /(?<![A-Za-z0-9_-])(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})(?![A-Za-z0-9_-])/,
  /(?<![A-Za-z0-9_-])AKIA[0-9A-Z]{16}(?![A-Za-z0-9_-])/,
  /(?<![A-Za-z0-9_-])(?:sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}|(?:sk|rk)_live_[A-Za-z0-9]{16,})(?![A-Za-z0-9_-])/,
  /(?<![A-Za-z0-9_-])xox[baprs]-[A-Za-z0-9-]{16,}(?![A-Za-z0-9_-])/,
  /(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])/,
  /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?![A-Za-z0-9_-])/,
  /\bAuthorization"?\s*:\s*"?(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{12,}/i,
];

const SINGLE_TAIL_SECRET_KEYS = new Set([
  "password",
  "passwd",
  "passphrase",
  "secret",
  "secrets",
  "token",
  "authorization",
  "cookie",
  "cookies",
  "credentials",
  "credential",
]);

const TWO_TAIL_SECRET_KEYS = new Set([
  "api_key",
  "secret_key",
  "private_key",
  "signing_key",
  "root_key",
  "session_id",
  "access_key",
  "auth_key",
]);

function tokenizeKey(key) {
  return key
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

function isForbiddenSecretKey(key) {
  const tokens = tokenizeKey(key);
  if (tokens.length === 0) return false;
  const tail1 = tokens[tokens.length - 1];
  if (SINGLE_TAIL_SECRET_KEYS.has(tail1)) return true;
  if (tokens.length >= 2) {
    const tail2 = `${tokens[tokens.length - 2]}_${tail1}`;
    if (TWO_TAIL_SECRET_KEYS.has(tail2)) return true;
  }
  return false;
}

function hasPopulatedSecretValue(rootValue) {
  const stack = [rootValue];
  while (stack.length > 0) {
    const cur = stack.pop();
    if (cur === null || cur === undefined || typeof cur === "boolean") continue;
    if (typeof cur === "string") {
      if (cur.trim().length > 0) return true;
      continue;
    }
    if (typeof cur === "number") return true;
    if (Array.isArray(cur)) {
      for (let i = cur.length - 1; i >= 0; i -= 1) stack.push(cur[i]);
      continue;
    }
    if (typeof cur === "object") {
      for (const nestedKey of Object.keys(cur)) stack.push(cur[nestedKey]);
    }
  }
  return false;
}

function hasExecutableMode(st) {
  if (process.platform === "win32") return false;
  return (st.mode & 0o111) !== 0;
}

function assertPrivateDirectory(dirPath, missingCode = "skill_source_missing", invalidCode = "skill_source_invalid") {
  let st;
  try {
    st = lstatSync(dirPath);
  } catch (error) {
    refuse(error?.code === "ENOENT" ? missingCode : invalidCode, dirPath);
  }
  if (!st.isDirectory() || st.isSymbolicLink()) {
    refuse(invalidCode, dirPath);
  }
  if (typeof process.getuid === "function" && st.uid !== process.getuid()) {
    refuse(invalidCode, `${dirPath}: directory not owned by current user`);
  }
  if ((st.mode & 0o022) !== 0) {
    refuse(invalidCode, `${dirPath}: group- or world-writable (run chmod -R go-w)`);
  }
  try {
    if (realpathSync(dirPath) !== dirPath) {
      refuse(invalidCode, `${dirPath}: path contains a symlinked ancestor (use realpath)`);
    }
  } catch (error) {
    if (error instanceof ContractError) throw error;
    refuse(invalidCode, dirPath);
  }
}

function readDirectoryNames(directory, entryCountRef) {
  let handle;
  try {
    handle = opendirSync(directory);
  } catch (error) {
    if (error instanceof ContractError) throw error;
    refuse("skill_source_invalid", directory);
  }
  const names = [];
  try {
    for (let entry = handle.readSync(); entry !== null; entry = handle.readSync()) {
      entryCountRef.count += 1;
      if (entryCountRef.count > SKILL_BUNDLE_LIMITS.maxEntries) refuse("skill_source_limits_exceeded", directory);
      names.push(entry.name);
    }
  } finally {
    handle.closeSync();
  }
  names.sort(compareCodePoints);
  return names;
}

function describeCustodyFailure(rel, st) {
  if ((st.mode & 0o022) !== 0) return `${rel}: group- or world-writable (run chmod -R go-w)`;
  if (st.nlink !== 1) return `${rel}: hardlinks forbidden`;
  if (typeof process.getuid === "function" && st.uid !== process.getuid()) return `${rel}: file not owned by current user`;
  return rel;
}

function scanSourceTree(sourceDir) {
  const files = new Map();
  const folded = new Set();
  let totalBytes = 0;
  // Match core packer's BagIt entry count: 5 top-level entries plus payload.
  const entryCountRef = { count: 5 };

  const visit = (relative, depth) => {
    if (depth > SKILL_BUNDLE_LIMITS.maxDepth) refuse("skill_source_limits_exceeded", relative || sourceDir);
    const directory = relative ? path.join(sourceDir, relative) : sourceDir;
    const names = readDirectoryNames(directory, entryCountRef);
    if (relative !== "" && names.length === 0) refuse("skill_source_invalid", relative);

    for (const name of names) {
      const rel = relative ? `${relative}/${name}` : name;
      if (!isNormalizedPayloadPath(rel)) refuse("skill_source_path_invalid", rel);
      if (Buffer.byteLength(`data/${rel}`) > SKILL_BUNDLE_LIMITS.maxPathBytes) refuse("skill_source_limits_exceeded", rel);
      const key = normalizeCollisionKey(rel);
      if (folded.has(key)) refuse("skill_source_case_collision", rel);
      folded.add(key);

      const abs = path.join(sourceDir, rel);
      let st;
      try {
        st = lstatSync(abs);
      } catch (error) {
        if (error instanceof ContractError) throw error;
        refuse("skill_source_invalid", rel);
      }
      if (st.isSymbolicLink() || (!st.isFile() && !st.isDirectory())) refuse("skill_source_entry_type_invalid", rel);
      if (st.isDirectory()) {
        if (typeof process.getuid === "function" && st.uid !== process.getuid()) {
          refuse("skill_source_invalid", `${rel}: directory not owned by current user`);
        }
        if ((st.mode & 0o022) !== 0) {
          refuse("skill_source_invalid", `${rel}: group- or world-writable (run chmod -R go-w)`);
        }
        visit(rel, depth + 1);
        continue;
      }
      if (hasExecutableMode(st)) refuse("skill_executable_bit_forbidden", rel);
      if (st.size > SKILL_BUNDLE_LIMITS.maxFileBytes) refuse("skill_source_limits_exceeded", rel);
      let bytes;
      try {
        bytes = readCustodyFile(abs, {
          maxBytes: SKILL_BUNDLE_LIMITS.maxFileBytes,
          refusal: "skill_source_file_invalid",
        });
      } catch (error) {
        if (error instanceof ContractError) {
          refuse(error.code, describeCustodyFailure(rel, st));
        }
        throw error;
      }
      totalBytes += bytes.length;
      if (files.size + 1 > SKILL_BUNDLE_LIMITS.maxFiles || totalBytes > SKILL_BUNDLE_LIMITS.maxTotalBytes) {
        refuse("skill_source_limits_exceeded", rel);
      }
      files.set(rel, bytes);
    }
  };

  visit("", 1);
  return files;
}

function checkSecretText(text, rel, { isJson = false } = {}) {
  for (const pattern of SECRET_TEXT_PATTERNS) {
    if (pattern.test(text)) refuse("skill_secret_leak_detected", rel);
  }
  for (const line of text.split(/\r?\n/)) {
    if (/\bcurl\b/.test(line) && /(?:^|\s)(?:-u\s*|--user(?:\s+|=))["']?[^\s"':]+:[^\s"']+/.test(line)) {
      refuse("skill_secret_leak_detected", rel);
    }
    if (!isJson) {
      const yamlMatch = /^\s*(?:-\s+)?(["']?)([A-Za-z_][A-Za-z0-9_.-]{0,63})\1\s*:\s*(\S.*)$/.exec(line);
      if (yamlMatch && isForbiddenSecretKey(yamlMatch[2])) {
        let val = yamlMatch[3].trim();
        if (yamlMatch[1] && val.endsWith(",")) val = val.slice(0, -1).trim();
        const isBlank = val.length === 0 || val.startsWith("#") || /^(?:""|''|null|~|true|false|\{\}|\[\])$/i.test(val);
        if (!isBlank) refuse("skill_secret_leak_detected", `${rel}:${yamlMatch[2]}`);
      }
    }
  }
}

function checkForbiddenJsonKeys(rootValue, rel) {
  const stack = [rootValue];
  while (stack.length > 0) {
    const value = stack.pop();
    if (value === null || typeof value !== "object") continue;
    if (Array.isArray(value)) {
      for (let i = value.length - 1; i >= 0; i -= 1) stack.push(value[i]);
      continue;
    }
    for (const key of Object.keys(value)) {
      if (isForbiddenSecretKey(key) && hasPopulatedSecretValue(value[key])) {
        refuse("skill_secret_leak_detected", `${rel}:${key}`);
      }
      stack.push(value[key]);
    }
  }
}

function decodeStrictUtf8(bytes, failureCode, detail) {
  try {
    return UTF8_FATAL.decode(bytes);
  } catch {
    refuse(failureCode, detail);
  }
}

/** Validates a Client Skill source tree (`skill.json`, instructions, fixtures, custody). */
export function validateSkillSourceDirectory(sourceDir) {
  if (typeof sourceDir !== "string" || sourceDir.length === 0) refuse("skill_source_invalid");
  const resolved = path.resolve(sourceDir);
  assertPrivateDirectory(resolved, "skill_source_missing", "skill_source_invalid");

  const files = scanSourceTree(resolved);
  const manifestBytes = files.get(SKILL_MANIFEST_RELATIVE_PATH);
  if (!manifestBytes) refuse("skill_manifest_missing");

  let manifest;
  try {
    manifest = JSON.parse(decodeStrictUtf8(manifestBytes, "skill_manifest_invalid", SKILL_MANIFEST_RELATIVE_PATH));
  } catch (error) {
    if (error instanceof ContractError) throw error;
    refuse("skill_manifest_invalid", SKILL_MANIFEST_RELATIVE_PATH);
  }
  const manifestProblem = validateSkillManifest(manifest);
  if (manifestProblem !== null) refuse(manifestProblem, SKILL_MANIFEST_RELATIVE_PATH);

  const instructionBytes = files.get(manifest.instructions);
  if (!instructionBytes) refuse("skill_instructions_invalid", manifest.instructions);
  const instructionText = decodeStrictUtf8(instructionBytes, "skill_instructions_invalid", manifest.instructions);
  if (instructionText.trim().length === 0) refuse("skill_instructions_invalid", manifest.instructions);

  const fixtures = manifest.regressionFixtures ?? [];
  for (const fixtureRel of fixtures) {
    const fixtureBytes = files.get(fixtureRel);
    if (!fixtureBytes) refuse("skill_fixture_invalid", fixtureRel);
    const fixtureText = decodeStrictUtf8(fixtureBytes, "skill_fixture_invalid", fixtureRel);
    if (fixtureText.trim().length === 0) refuse("skill_fixture_invalid", fixtureRel);
    if (fixtureRel.toLowerCase().endsWith(".json")) {
      try {
        JSON.parse(fixtureText);
      } catch {
        refuse("skill_fixture_invalid", fixtureRel);
      }
    }
  }

  for (const [rel, bytes] of files.entries()) {
    const isJson = rel.toLowerCase().endsWith(".json");
    const text = decodeStrictUtf8(
      bytes,
      isJson ? "skill_fixture_invalid" : "skill_source_file_invalid",
      rel,
    );
    checkSecretText(text, rel, { isJson });
    if (isJson && rel !== SKILL_MANIFEST_RELATIVE_PATH) {
      let parsed;
      try {
        parsed = JSON.parse(text);
      } catch {
        refuse("skill_fixture_invalid", rel);
      }
      checkForbiddenJsonKeys(parsed, rel);
    }
  }

  return {
    id: manifest.id,
    version: manifest.version,
    fileCount: files.size,
    instructions: manifest.instructions,
    regressionFixtures: [...fixtures],
  };
}

function listDefaultSkillDirs(skillsRoot) {
  assertPrivateDirectory(skillsRoot, "skill_source_missing", "skill_source_invalid");
  let handle;
  try {
    handle = opendirSync(skillsRoot);
  } catch (error) {
    if (error instanceof ContractError) throw error;
    refuse("skill_source_invalid", skillsRoot);
  }
  const names = [];
  try {
    for (let entry = handle.readSync(); entry !== null; entry = handle.readSync()) names.push(entry.name);
  } finally {
    handle.closeSync();
  }
  names.sort(compareCodePoints);
  const dirs = [];
  for (const name of names) {
    const child = path.join(skillsRoot, name);
    let st;
    try {
      st = lstatSync(child);
    } catch (error) {
      if (error instanceof ContractError) throw error;
      refuse("skill_source_invalid", child);
    }
    if (st.isSymbolicLink()) refuse("skill_source_invalid", child);
    if (st.isDirectory()) dirs.push(child);
  }
  if (dirs.length === 0) refuse("skill_source_missing", skillsRoot);
  return dirs;
}

const USAGE_TEXT = [
  "Usage:",
  "  wpx-validate-skill-source --source-dir <dir> [--json]",
  "  wpx-validate-skill-source --all [--json]",
].join("\n");

export function runValidateSkillSourceCli(
  argv,
  { stdout = process.stdout, stderr = process.stderr, skillsRoot = DEFAULT_SKILLS_ROOT } = {},
) {
  if (argv.length === 1 && (argv[0] === "--help" || argv[0] === "-h")) {
    stdout.write(`${USAGE_TEXT}\n`);
    return 0;
  }

  const flags = parseFlags(argv, { values: ["source-dir"], booleans: ["all", "json"] });
  const json = flags ? Boolean(flags.get("json")) : argv.includes("--json");

  const failUsage = detail => {
    if (json) stderr.write(`${JSON.stringify({ ok: false, code: "cli_arguments_invalid", detail })}\n`);
    else stderr.write(`${detail}\n${USAGE_TEXT}\n`);
    return 2;
  };

  if (!flags) return failUsage("invalid arguments");
  const hasSource = flags.has("source-dir");
  const hasAll = flags.has("all");
  if (hasSource === hasAll) return failUsage("specify either --source-dir <dir> or --all");

  try {
    const targets = hasAll ? listDefaultSkillDirs(path.resolve(skillsRoot)) : [flags.get("source-dir")];
    const validated = targets.map(target => validateSkillSourceDirectory(target));
    if (json) {
      stdout.write(`${JSON.stringify({ ok: true, validated })}\n`);
    } else {
      for (const item of validated) {
        stdout.write(`SKILL_SOURCE_OK ${item.id}@${item.version} files=${item.fileCount}\n`);
      }
    }
    return 0;
  } catch (error) {
    const code = error instanceof ContractError ? error.code : "skill_source_invalid";
    const detail = error instanceof ContractError && error.detail ? error.detail : undefined;
    if (json) {
      stderr.write(`${JSON.stringify({ ok: false, code, ...(detail ? { detail } : {}) })}\n`);
    } else {
      stderr.write(`SKILL_SOURCE_FAILED ${code}${detail ? ` (${detail})` : ""}\n`);
    }
    return 1;
  }
}

if (isCliEntrypoint(import.meta.url)) {
  process.exitCode = runValidateSkillSourceCli(process.argv.slice(2));
}
