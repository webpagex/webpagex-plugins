#!/usr/bin/env node
// Standalone zero-credential external Client Skill bundle verifier CLI
// (ADR-0055 D3, G5-ECOSYSTEM). Performs zero outbound network calls and accepts
// zero CMS credentials, session cookies, or Application Passwords.

import { closeSync, constants, fstatSync, lstatSync, openSync, readSync, realpathSync } from "node:fs";
import path from "node:path";
import process from "node:process";
import { isCliEntrypoint } from "./lib/wpx-contracts.mjs";
import {
  readCatalogTrustAnchorFile,
  skillCompatibilityAxisForError,
  verifySkillBundleDirectory,
} from "./lib/skill-bundle-verify.mjs";

const utf8Fatal = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const MAX_CLI_INPUT_BYTES = 1_048_576;
const MAX_TARGET_ABILITIES = 512;
const NOFOLLOW = constants.O_NOFOLLOW ?? 0;

const VALUE_FLAGS = new Set([
  "catalog-dir",
  "bundle-dir",
  "trust-anchor",
  "skill-id",
  "skill-version",
  "target",
  "unpack-dir",
  "now",
]);
const BOOL_FLAGS = new Set(["allow-advisory-warnings"]);
const REQUIRED_FLAGS = ["catalog-dir", "bundle-dir", "trust-anchor", "skill-id", "skill-version", "target"];

const TARGET_ALLOWED_KEYS = new Set([
  "pcv",
  "clientHost",
  "mcpProfile",
  "abilities",
  "bundleFormat",
  "signatureProfile",
]);
const TARGET_REQUIRED_KEYS = ["pcv", "clientHost", "mcpProfile", "abilities"];

function readBoundedJsonFile(filePath) {
  const abs = path.resolve(filePath);
  const st = lstatSync(abs);
  if (
    !st.isFile()
    || st.isSymbolicLink()
    || st.nlink !== 1
    || (st.mode & 0o022) !== 0
    || !Number.isSafeInteger(st.size)
    || st.size < 2
    || st.size > MAX_CLI_INPUT_BYTES
  ) {
    throw new Error("cli_input_json_invalid");
  }
  const dir = path.dirname(abs);
  if (realpathSync(dir) !== dir) {
    throw new Error("cli_input_json_invalid");
  }
  const fd = openSync(abs, constants.O_RDONLY | NOFOLLOW | (constants.O_NONBLOCK ?? 0));
  try {
    const opened = fstatSync(fd);
    if (!opened.isFile() || opened.size !== st.size || opened.dev !== st.dev || opened.ino !== st.ino) {
      throw new Error("cli_input_json_invalid");
    }
    const buf = Buffer.alloc(st.size + 1);
    let offset = 0;
    while (offset < buf.length) {
      const n = readSync(fd, buf, offset, buf.length - offset, null);
      if (n === 0) break;
      offset += n;
    }
    if (offset !== st.size) throw new Error("cli_input_json_invalid");
    return JSON.parse(utf8Fatal.decode(buf.subarray(0, offset)));
  } finally {
    closeSync(fd);
  }
}

function parseArgs(argv) {
  const args = new Map();
  let allowAdvisoryWarnings = false;
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (!token.startsWith("--")) {
      return null;
    }
    const flag = token.slice(2);
    if (BOOL_FLAGS.has(flag)) {
      if (allowAdvisoryWarnings) return null;
      allowAdvisoryWarnings = true;
      continue;
    }
    if (!VALUE_FLAGS.has(flag) || args.has(flag) || i + 1 >= argv.length) {
      return null;
    }
    const val = argv[i + 1];
    if (val.length === 0 || val.startsWith("--")) {
      return null;
    }
    args.set(flag, val);
    i += 1;
  }
  return { args, allowAdvisoryWarnings };
}

function parseClosedTargetJson(rawTarget) {
  if (!rawTarget || typeof rawTarget !== "object" || Array.isArray(rawTarget)) {
    return null;
  }
  for (const key of Object.keys(rawTarget)) {
    if (!TARGET_ALLOWED_KEYS.has(key)) return null;
  }
  for (const reqKey of TARGET_REQUIRED_KEYS) {
    if (!Object.hasOwn(rawTarget, reqKey)) return null;
  }
  if (
    typeof rawTarget.pcv !== "string" || rawTarget.pcv.length === 0 || rawTarget.pcv.length > 128
    || typeof rawTarget.clientHost !== "string" || rawTarget.clientHost.length === 0 || rawTarget.clientHost.length > 128
    || typeof rawTarget.mcpProfile !== "string" || rawTarget.mcpProfile.length === 0 || rawTarget.mcpProfile.length > 128
  ) {
    return null;
  }
  if (
    Object.hasOwn(rawTarget, "bundleFormat")
    && (typeof rawTarget.bundleFormat !== "string" || rawTarget.bundleFormat.length === 0 || rawTarget.bundleFormat.length > 128)
  ) {
    return null;
  }
  if (
    Object.hasOwn(rawTarget, "signatureProfile")
    && (typeof rawTarget.signatureProfile !== "string" || rawTarget.signatureProfile.length === 0 || rawTarget.signatureProfile.length > 128)
  ) {
    return null;
  }
  if (!Array.isArray(rawTarget.abilities) || rawTarget.abilities.length > MAX_TARGET_ABILITIES) {
    return null;
  }
  const abilityPairs = new Set();
  for (const a of rawTarget.abilities) {
    if (
      !a
      || typeof a !== "object"
      || Array.isArray(a)
      || Object.keys(a).sort().join(",") !== "abilityId,schemaVersion"
      || typeof a.abilityId !== "string"
      || a.abilityId.length === 0
      || a.abilityId.length > 128
      || !Number.isSafeInteger(a.schemaVersion)
      || a.schemaVersion < 1
    ) {
      return null;
    }
    abilityPairs.add(`${a.abilityId}@${a.schemaVersion}`);
  }
  return {
    pcv: rawTarget.pcv,
    clientHost: rawTarget.clientHost,
    mcpProfile: rawTarget.mcpProfile,
    ...(Object.hasOwn(rawTarget, "bundleFormat") ? { bundleFormat: rawTarget.bundleFormat } : {}),
    ...(Object.hasOwn(rawTarget, "signatureProfile") ? { signatureProfile: rawTarget.signatureProfile } : {}),
    hasAbility(abilityId, schemaVersion) {
      return abilityPairs.has(`${abilityId}@${schemaVersion}`);
    },
  };
}

export function runVerifySkillCli(argv, { stdout = process.stdout } = {}) {
  const failCli = (code, extra = {}) => {
    stdout.write(`${JSON.stringify({ ok: false, code, ...extra })}\n`);
    return 1;
  };

  try {
    const parsed = parseArgs(argv);
    if (!parsed) {
      return failCli("cli_arguments_invalid");
    }

    const { args, allowAdvisoryWarnings } = parsed;
    for (const key of REQUIRED_FLAGS) {
      if (!args.has(key)) {
        return failCli("cli_arguments_missing", { missing: key });
      }
    }

    const anchorRes = readCatalogTrustAnchorFile(path.resolve(args.get("trust-anchor")));
    if (!anchorRes.ok) {
      return failCli("cli_input_json_invalid");
    }

    let rawTarget;
    try {
      rawTarget = readBoundedJsonFile(args.get("target"));
    } catch {
      return failCli("cli_input_json_invalid");
    }

    const target = parseClosedTargetJson(rawTarget);
    if (!target) {
      return failCli("cli_input_json_invalid");
    }

    const now = args.get("now") ?? new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
    const anchor = {
      ...anchorRes.value,
      now,
    };

    const result = verifySkillBundleDirectory({
      catalogDir: args.get("catalog-dir"),
      bundleDir: args.get("bundle-dir"),
      anchor,
      skillId: args.get("skill-id"),
      skillVersion: args.get("skill-version"),
      target,
      ...(args.has("unpack-dir") ? { unpackDir: path.resolve(args.get("unpack-dir")) } : {}),
      allowAdvisoryWarnings,
    });

    if (!result.ok) {
      const axis = skillCompatibilityAxisForError(result.code);
      return failCli(result.code, axis ? { axis } : {});
    }

    stdout.write(`${JSON.stringify({ ok: true, verified: result.value })}\n`);
    return 0;
  } catch {
    return failCli("skill_verify_failed");
  }
}

if (isCliEntrypoint(import.meta.url)) {
  process.exitCode = runVerifySkillCli(process.argv.slice(2));
}
