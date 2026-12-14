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
  /(?<![A-Za-z0-9_-])wpx1\.[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/,
  /(?<![A-Za-z0-9_-])(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})(?![A-Za-z0-9_-])/,
  /(?<![A-Za-z0-9_-])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9_-])/,
  /(?<![A-Za-z0-9_-])(?:sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}|(?:sk|rk)_live_[A-Za-z0-9]{16,})(?![A-Za-z0-9_-])/,
  /(?<![A-Za-z0-9_-])npm_[A-Za-z0-9]{36}(?![A-Za-z0-9_-])/,
  /(?<![A-Za-z0-9_-])xox[baprs]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9_-])/,
  /(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])/,
  /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?![A-Za-z0-9_-])/,
  /\bAuthorization"?\s*:\s*"?(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{12,}/i,
];

const COMPACT_SECRET_SUFFIXES = [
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
  "apikey",
  "secretkey",
  "privatekey",
  "signingkey",
  "rootkey",
  "accesskey",
  "authkey",
];

const BENIGN_SESSIONID_SUFFIXES = [
  "possessionid",
  "obsessionid",
];

function isForbiddenSecretKey(key) {
  const compact = key.toLowerCase().replace(/[^a-z0-9]/g, "");
  if (compact.length === 0) return false;
  if (COMPACT_SECRET_SUFFIXES.some(suffix => compact.endsWith(suffix))) return true;
  if (compact.endsWith("sessionid")) {
    return !BENIGN_SESSIONID_SUFFIXES.some(benign => compact.endsWith(benign));
  }
  return false;
}

function sanitizeKeyForDetail(key) {
  const cleaned = String(key).replace(/[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, "?");
  return cleaned.length > 64 ? `${cleaned.slice(0, 61)}...` : cleaned;
}

function parseYamlScalar(raw, allowTrailingComma = false) {
  let s = raw.trim();
  if (allowTrailingComma && s.endsWith(",")) s = s.slice(0, -1).trim();
  if (s.length === 0 || s.startsWith("#")) return { kind: "blank" };

  const quote = s[0];
  if (quote === "\"" || quote === "'") {
    for (let i = 1; i < s.length; i += 1) {
      if (s[i] === "\\" || (quote === "'" && s[i] === "'")) {
        if (s[i] === "\\" || s[i + 1] === "'") {
          i += 1;
          continue;
        }
      }
      if (s[i] === quote) {
        const afterQuote = s.slice(i + 1);
        const rest = allowTrailingComma ? afterQuote.replace(/^\s*,/, "") : afterQuote;
        if (rest.trim().length === 0 || /^\s+#/.test(rest)) {
          const inner = s.slice(1, i).trim();
          return inner.length === 0 ? { kind: "blank" } : { kind: "quoted", value: inner };
        }
        return { kind: "token", value: s };
      }
    }
    const rest = s.slice(1).trim();
    return rest.length === 0 ? { kind: "blank" } : { kind: "quoted", value: rest };
  }

  const commentIdx = s.search(/\s#/);
  let prefix = (commentIdx >= 0 ? s.slice(0, commentIdx) : s).trim();
  if (allowTrailingComma && prefix.endsWith(",")) prefix = prefix.slice(0, -1).trim();
  if (prefix.length === 0 || /^(?:null|~|true|false|\{\}|\[\])$/i.test(prefix)) {
    return { kind: "blank" };
  }
  return /\s/.test(prefix) ? { kind: "prose", value: prefix } : { kind: "token", value: prefix };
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

function writableHint(label) {
  return process.platform === "win32"
    ? `${label}: POSIX file-mode custody checks require Linux or macOS`
    : `${label}: group- or world-writable (run chmod -R go-w)`;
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
    refuse(invalidCode, writableHint(dirPath));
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
  if ((st.mode & 0o022) !== 0) return writableHint(rel);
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
          refuse("skill_source_invalid", writableHint(rel));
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

const YAML_KEY_LINE_RE = /^(\s*)(?:-\s+)?(["']?)([A-Za-z_][A-Za-z0-9_.-]{0,63})\2\s*:\s*(.*)$/;
const YAML_ANY_KEY_START_RE = /^(?:-\s+)?(["']?)[A-Za-z_][A-Za-z0-9_.-]{0,63}\1\s*:(?:\s|$)/;
const ENV_ASSIGN_LINE_RE = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]{0,63})\s*=\s*(\S.*)$/;
const INLINE_KV_RE = /[{,]\s*(["']?)([A-Za-z_][A-Za-z0-9_.-]{0,63})\1\s*:\s*(\{\}|\[\]|"(?:\\[^\r\n]|[^"\\\r\n])*"|'(?:\\[^\r\n]|[^'\\\r\n])*'|[^,\s{}\[\]"'#\r\n]+)/g;
const ENV_VAR_REF_RE = /^\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\})$/;
const ANGLE_PLACEHOLDER_RE = /^<(?:[a-z]{2,}(?:-[a-z]{2,})+|YOUR(?:_[A-Z]{2,})+|placeholder|redacted|omitted|token|secret|password|passphrase|key|value)>$/;
const MD_DOC_TYPE_WORDS = new Set([
  "string",
  "number",
  "boolean",
  "object",
  "array",
  "any",
  "unknown",
  "void",
  "never",
  "undefined",
  "none",
  "optional",
  "required",
]);
const MD_PROSE_LEAD_WORDS = new Set([
  "a", "an", "the", "no", "not", "none", "never", "only",
  "optional", "required", "empty", "omitted", "redacted",
  "stored", "read", "loaded", "passed", "provided", "supplied",
  "returned", "issued", "generated", "used", "set", "configured",
  "must", "should", "can", "may", "will", "is", "are", "see",
  "for", "from", "in", "of", "to", "via", "when", "if",
]);
const MD_PROSE_WORD_RE = /^`?(?:--[a-z][a-z-]{1,30}|[A-Za-z][a-z'-]{0,24}|[A-Z]{2,5})`?[.,;:!?)]?$/;
const INLINE_VALUE_END_CHARS = new Set([",", "}", ")", ";", "`"]);

function isAllowedPlaceholder(parsed, { isMarkdown, allowEnvVarRef }) {
  if (parsed.kind !== "token" && parsed.kind !== "quoted") return false;
  if (allowEnvVarRef && ENV_VAR_REF_RE.test(parsed.value)) return true;
  if (isMarkdown && ANGLE_PLACEHOLDER_RE.test(parsed.value)) return true;
  return false;
}

function isRefusedScalar(parsed, { allowProse, isMarkdown, allowEnvVarRef = false }) {
  if (parsed.kind === "blank") return false;
  if (parsed.kind === "prose") return !allowProse;
  return !isAllowedPlaceholder(parsed, { isMarkdown, allowEnvVarRef });
}

function checkSecretText(text, rel, { isJson = false, isMarkdown = false } = {}) {
  for (const pattern of SECRET_TEXT_PATTERNS) {
    if (pattern.test(text)) refuse("skill_secret_leak_detected", rel);
  }
  const lines = text.split(/\r?\n/);
  let pendingYaml = null;
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (/\bcurl\b/.test(line) && /(?:^|\s)(?:-u\s*|--user(?:\s+|=))["']?[^\s"':]+:[^\s"']+/.test(line)) {
      refuse("skill_secret_leak_detected", rel);
    }
    if (isJson) continue;

    const trimmed = line.trim();
    if (pendingYaml !== null && trimmed.length > 0 && !trimmed.startsWith("#")) {
      const lineIndent = line.length - line.trimStart().length;
      const isKeyLine = YAML_ANY_KEY_START_RE.test(trimmed);
      if (trimmed.startsWith("- ") && lineIndent >= (pendingYaml.itemIndent ?? pendingYaml.keyIndent)) {
        if (pendingYaml.itemIndent === null) pendingYaml.itemIndent = lineIndent;
        if (!isKeyLine) {
          const nextParsed = parseYamlScalar(trimmed.slice(2), false);
          if (isRefusedScalar(nextParsed, { allowProse: isMarkdown, isMarkdown })) {
            refuse("skill_secret_leak_detected", pendingYaml.keyDetail);
          }
        }
      } else {
        if (pendingYaml.itemIndent === null && lineIndent > pendingYaml.keyIndent && !isKeyLine) {
          const nextParsed = parseYamlScalar(trimmed, false);
          if (isRefusedScalar(nextParsed, { allowProse: isMarkdown, isMarkdown })) {
            refuse("skill_secret_leak_detected", pendingYaml.keyDetail);
          }
        }
        pendingYaml = null;
      }
    }

    const yamlMatch = YAML_KEY_LINE_RE.exec(line);
    if (yamlMatch && isForbiddenSecretKey(yamlMatch[3])) {
      const indent = yamlMatch[1].length;
      const quoted = Boolean(yamlMatch[2]);
      const keyDetail = `${rel}:${sanitizeKeyForDetail(yamlMatch[3])}`;
      const rhs = yamlMatch[4];
      const parsed = parseYamlScalar(rhs, quoted);
      if (isRefusedScalar(parsed, { allowProse: isMarkdown, isMarkdown })) {
        refuse("skill_secret_leak_detected", keyDetail);
      }
      if (parsed.kind === "blank" && (rhs.trim().length === 0 || rhs.trim().startsWith("#"))) {
        pendingYaml = { keyDetail, keyIndent: indent, itemIndent: null };
      }
    }

    const envMatch = ENV_ASSIGN_LINE_RE.exec(line);
    if (envMatch && isForbiddenSecretKey(envMatch[1])) {
      const parsed = parseYamlScalar(envMatch[2], false);
      if (isRefusedScalar(parsed, { allowProse: false, isMarkdown, allowEnvVarRef: true })) {
        refuse("skill_secret_leak_detected", `${rel}:${sanitizeKeyForDetail(envMatch[1])}`);
      }
    }

    INLINE_KV_RE.lastIndex = 0;
    let bracePos = 0;
    let braceDepth = 0;
    let lineHasClose = null;
    let braceBalance = null;
    let braceSuffixMin = null;
    const hasUnmatchedCloseAhead = startIdx => {
      if (lineHasClose === null) lineHasClose = line.includes("}");
      if (!lineHasClose) return false;
      if (braceBalance === null) {
        const len = line.length;
        braceBalance = new Int32Array(len + 1);
        for (let k = 0; k < len; k += 1) {
          const ch = line[k];
          braceBalance[k + 1] = braceBalance[k] + (ch === "{" ? 1 : ch === "}" ? -1 : 0);
        }
        braceSuffixMin = new Int32Array(len + 1);
        braceSuffixMin[len] = braceBalance[len];
        for (let k = len - 1; k >= 0; k -= 1) {
          braceSuffixMin[k] = Math.min(braceBalance[k], braceSuffixMin[k + 1]);
        }
      }
      return braceSuffixMin[startIdx] < braceBalance[startIdx];
    };
    for (let match = INLINE_KV_RE.exec(line); match !== null; match = INLINE_KV_RE.exec(line)) {
      if (!isForbiddenSecretKey(match[2])) continue;
      const rawVal = match[3];
      const parsed = parseYamlScalar(rawVal, false);
      if (parsed.kind === "blank") continue;
      if (!isMarkdown) {
        if (parsed.kind === "quoted" || parsed.kind === "token") {
          refuse("skill_secret_leak_detected", `${rel}:${sanitizeKeyForDetail(match[2])}`);
        }
        continue;
      }

      while (bracePos < match.index) {
        const ch = line[bracePos];
        if (ch === "{") braceDepth += 1;
        else if (ch === "}") braceDepth = Math.max(0, braceDepth - 1);
        bracePos += 1;
      }

      const matchEnd = match.index + match[0].length;
      let wsEnd = matchEnd;
      while (wsEnd < line.length && (line[wsEnd] === " " || line[wsEnd] === "\t")) wsEnd += 1;
      const trailingVal = rawVal.endsWith(")") && match[0][0] === "," && parsed.kind === "token"
        ? rawVal.slice(0, -1)
        : rawVal;
      const closedByParen = trailingVal !== rawVal;
      const isCommentStart = wsEnd > matchEnd && line[wsEnd] === "#";
      const endsCleanly = closedByParen || wsEnd === line.length || INLINE_VALUE_END_CHARS.has(line[wsEnd]) || isCommentStart;

      // 1. Exact case-sensitive Markdown doc type word covering the whole value up to delimiter.
      if (parsed.kind === "token" && endsCleanly && MD_DOC_TYPE_WORDS.has(trailingVal)) {
        continue;
      }

      // 2. Strict placeholder-shaped <...> covering the whole value up to delimiter.
      const placeholderCandidate = parsed.kind === "token" ? trailingVal : parsed.value;
      if ((parsed.kind === "token" || parsed.kind === "quoted") && endsCleanly && ANGLE_PLACEHOLDER_RE.test(placeholderCandidate)) {
        continue;
      }

      // 3. Unquoted comma-separated Markdown prose description outside braces.
      if (match[0][0] === "," && parsed.kind === "token" && !closedByParen && braceDepth === 0) {
        if (!hasUnmatchedCloseAhead(matchEnd)) {
          let clauseEnd = matchEnd;
          while (clauseEnd < line.length) {
            const ch = line[clauseEnd];
            if (ch === "," || ch === "{" || ch === "}") break;
            clauseEnd += 1;
          }
          const words = `${rawVal}${line.slice(matchEnd, clauseEnd)}`.trim().split(/\s+/).filter(Boolean);
          if (
            words.length >= 2 &&
            MD_PROSE_LEAD_WORDS.has(words[0].toLowerCase()) &&
            words.every(word => MD_PROSE_WORD_RE.test(word))
          ) {
            continue;
          }
        }
      }

      if (parsed.kind === "quoted" || parsed.kind === "token") {
        refuse("skill_secret_leak_detected", `${rel}:${sanitizeKeyForDetail(match[2])}`);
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
        refuse("skill_secret_leak_detected", `${rel}:${sanitizeKeyForDetail(key)}`);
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
    const lowerRel = rel.toLowerCase();
    const isJson = lowerRel.endsWith(".json");
    const isMarkdown = lowerRel.endsWith(".md") || lowerRel.endsWith(".markdown");
    const text = decodeStrictUtf8(
      bytes,
      isJson ? "skill_fixture_invalid" : "skill_source_file_invalid",
      rel,
    );
    checkSecretText(text, rel, { isJson, isMarkdown });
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
