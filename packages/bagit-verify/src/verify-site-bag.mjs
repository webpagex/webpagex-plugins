#!/usr/bin/env node
// Independent zero-credential offline verifier for WebpageX BagIt archives
// (`ADR-0059` D1 & D3).
//
// Portability boundary (`ADR-0059` D1): MUST rely strictly on Node.js built-in
// modules (`node:crypto`, `node:fs`, `node:path`, `node:process`) with ZERO
// imports from `apps/webpagex/` or external packages so it can be published
// standalone as `wpx-bagit-verify`.

import { createHash } from "node:crypto";
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  opendirSync,
  openSync,
  readSync,
  realpathSync,
} from "node:fs";
import path from "node:path";
import process from "node:process";

const NOFOLLOW = constants.O_NOFOLLOW ?? 0;
const CHUNK_BYTES = 64 * 1024;
const UUID_V7_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const SHA512_HEX_RE = /^[0-9a-f]{128}$/;
const SHA256_B64URL_RE = /^[A-Za-z0-9_-]{43}$/;
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/;
const ENTRY_NAME_RE = /^[A-Za-z0-9._-]{1,255}$/;
const BAGIT_TXT_EXACT = "BagIt-Version: 1.0\nTag-File-Character-Encoding: UTF-8\n";
const TAG_FILES = Object.freeze([
  "bag-info.txt",
  "bagit.txt",
  "manifest-sha512.txt",
  "webpagex-export.json",
]);
const SYNC_MARKER_FILE = "sync-complete.json";
const REDACTED_TOMBSTONE_SCHEMA = "wpx.redacted-tombstone.v1";
const REDACTED_TITLE_SENTINEL = "[REDACTED]";
const AUDIT_REDACTED_TOMBSTONE_SCHEMA = "wpx.redacted-audit-snapshot.v1";
const PUBLIC_CONTENT_DIGEST_PROFILE = "wpx.revision-public-content.v1";
const EVIDENCE_DIGEST_PROFILE = "wpx.revision-evidence.v1";
const LAYOUT_DIRS = new Set(["", "data", "data/media", "data/media/bytes", "data/records"]);

// Excluded tables per `ADR-0049` D4, `ADR-0058` D3, and `ADR-0059` D3.
const EXCLUDED_TABLES = new Set([
  "admin_post_reservations",
  "application_passwords",
  "bulk_lifecycle_runs",
  "channel_credentials",
  "channel_egress_budgets",
  "channel_executor_accounts",
  "channel_executor_tasks",
  "channel_executors",
  "channel_metrics_reads",
  "compliance_cli_countersigns",
  "compliance_erasure_pending",
  "credential_usage_windows",
  "domain_events",
  "event_webhook_deliveries",
  "event_webhook_secrets",
  "human_password_mutations",
  "idempotency_records",
  "jobs",
  "media_derivatives",
  "network_audit_records",
  "network_idempotency_records",
  "outbox_messages",
  "plugin_candidates",
  "plugin_egress_budgets",
  "plugin_egress_operations",
  "plugin_provider_authorizations",
  "plugin_task_attempts",
  "plugin_tasks",
  "post_autosaves",
  "search_documents",
  "site_quotas",
  "support_access_grants",
  "support_access_policies",
  "syndication_attempts",
  "syndication_compliance_removals",
  "syndication_observations",
  "syndication_receipts",
  "theme_previews",
  "theme_switches",
  "workflow_runs",
]);

// The record sets a Site export holds, in the order its manifest lists them,
// and the inventory version they belong to (`site-export-inventory.ts`,
// `ADR-0059` D3 "exact site-export-inventory completeness"). A bag that lists
// any other set, or leaves one out, is refused. The kernel test
// `s3-bagit-sync-and-verifier` pins these to core's inventory.
const INVENTORY_VERSION = 13;
const EXPORTED_RECORD_SETS = Object.freeze([
  "agent_governance_policies",
  "approval_requests",
  "audit_records",
  "channel_bindings",
  "content_feedback_annotations",
  "content_relations",
  "event_webhook_subscriptions",
  "legal_holds",
  "mcp_exposure_policies",
  "media",
  "media_provenance",
  "menu_items",
  "menu_locations",
  "menus",
  "plugin_grants",
  "plugin_installations",
  "policy_decisions",
  "post_canonicals",
  "post_legal_snapshots",
  "post_terms",
  "posts",
  "publication_metric_snapshots",
  "publication_policies",
  "publication_slots",
  "publications",
  "published_paths",
  "redaction_records",
  "resource_scope_grants",
  "revisions",
  "role_assignments",
  "roles",
  "scheduled_actions",
  "site_memberships",
  "site_settings",
  "site_visibility",
  "syndication_links",
  "takedowns",
  "terms",
  "theme_customizations",
  "theme_selections",
]);

/** The inventory this verifier checks bags against. */
export const SITE_BAG_INVENTORY = Object.freeze({
  version: INVENTORY_VERSION,
  recordSets: EXPORTED_RECORD_SETS,
  excludedTables: Object.freeze([...EXCLUDED_TABLES].sort()),
});

const DEFAULT_LIMITS = Object.freeze({
  maxEntries: 60_000,
  maxBytes: 2 * 1024 * 1024 * 1024,
  maxTextFileBytes: 64 * 1024 * 1024,
});

const UTF8_DECODER = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

class BagVerificationError extends Error {
  constructor(code, detail, entryPath = null) {
    super(detail ? `${code}: ${detail}` : code);
    this.code = code;
    this.detail = detail;
    this.entryPath = entryPath;
  }
}

function failVerify(code, detail, entryPath = null) {
  throw new BagVerificationError(code, detail, entryPath);
}

function hasLoneSurrogate(value) {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        i += 1;
        continue;
      }
      return true;
    }
    if (code >= 0xdc00 && code <= 0xdfff) return true;
  }
  return false;
}

function isPlainObject(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/** Strict RFC 8785 JSON Canonicalization Scheme (JCS) over I-JSON values. */
export function canonicalJson(value, depth = 0, seen = new Set()) {
  if (depth > 64) failVerify("site_export_json_invalid", "maximum JSON depth exceeded");
  if (value === null || typeof value === "boolean") return JSON.stringify(value);
  if (typeof value === "number") {
    if (!Number.isFinite(value)) failVerify("site_export_json_invalid", "non-finite number");
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (typeof value === "string") {
    if (hasLoneSurrogate(value)) failVerify("site_export_json_invalid", "lone UTF-16 surrogate");
    return JSON.stringify(value);
  }
  if (typeof value !== "object") failVerify("site_export_json_invalid", "non-JSON type");
  if (typeof value.toJSON === "function") failVerify("site_export_json_invalid", "toJSON not allowed");
  if (seen.has(value)) failVerify("site_export_json_invalid", "circular reference");
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      const items = new Array(value.length);
      for (let i = 0; i < value.length; i += 1) {
        if (!Object.prototype.hasOwnProperty.call(value, i)) {
          failVerify("site_export_json_invalid", "sparse array not allowed");
        }
        items[i] = canonicalJson(value[i], depth + 1, seen);
      }
      return `[${items.join(",")}]`;
    }
    if (!isPlainObject(value)) failVerify("site_export_json_invalid", "non-plain object");
    const keys = Object.keys(value).sort();
    const entries = [];
    for (const key of keys) {
      if (hasLoneSurrogate(key)) failVerify("site_export_json_invalid", "lone surrogate key");
      const val = value[key];
      if (val === undefined) failVerify("site_export_json_invalid", "undefined property");
      entries.push(`${JSON.stringify(key)}:${canonicalJson(val, depth + 1, seen)}`);
    }
    return `{${entries.join(",")}}`;
  } finally {
    seen.delete(value);
  }
}

function sha256Base64Url(bytesOrUtf8) {
  return createHash("sha256").update(bytesOrUtf8).digest("base64url");
}

function sha512Hex(bytes) {
  return createHash("sha512").update(bytes).digest("hex");
}

function lstatOrNull(target) {
  try {
    return lstatSync(target);
  } catch (err) {
    if (err && err.code === "ENOENT") return null;
    throw err;
  }
}

function parseJsonSafe(rawText, label, entryPath = null) {
  try {
    return JSON.parse(rawText);
  } catch {
    failVerify("site_export_json_invalid", `${label} is not valid JSON`, entryPath);
  }
}

function isAllowedBagEntry(relativePath) {
  if (
    typeof relativePath !== "string"
    || relativePath.length === 0
    || relativePath.length > 512
    || CONTROL_CHARS_RE.test(relativePath)
    || relativePath.startsWith("/")
    || relativePath.endsWith("/")
    || relativePath.includes("\\")
  ) {
    return { ok: false, reason: "invalid_path" };
  }
  const segs = relativePath.split("/");
  if (segs.some(seg => seg === "." || seg === ".." || !ENTRY_NAME_RE.test(seg))) {
    return { ok: false, reason: "invalid_path" };
  }
  if (
    TAG_FILES.includes(relativePath)
    || relativePath === "tagmanifest-sha512.txt"
    || relativePath === SYNC_MARKER_FILE
    || relativePath === "data/site.json"
    || relativePath === "data/users.jsonl"
    || relativePath === "data/media/inventory.json"
  ) {
    return { ok: true };
  }
  const recordMatch = /^data\/records\/([a-z_]+)\.jsonl$/.exec(relativePath);
  if (recordMatch) {
    const tableName = recordMatch[1];
    if (EXCLUDED_TABLES.has(tableName)) {
      return { ok: false, reason: "excluded_table", tableName };
    }
    return { ok: true };
  }
  const mediaMatch = /^data\/media\/bytes\/([^/]+)$/.exec(relativePath);
  if (mediaMatch && UUID_V7_RE.test(mediaMatch[1])) {
    return { ok: true };
  }
  return { ok: false, reason: "unexpected_file" };
}

function walkBagTree(bagRoot, limits) {
  const rootLstat = lstatOrNull(bagRoot);
  if (!rootLstat || !rootLstat.isDirectory() || rootLstat.isSymbolicLink()) {
    failVerify("site_export_root_invalid", "bag directory does not exist or is not a real directory");
  }
  const realRoot = realpathSync(bagRoot);
  const files = new Map();
  const dirs = new Map([["", rootLstat]]);
  const seenLower = new Set();

  function visitDir(relDir) {
    const fullDir = relDir === "" ? realRoot : path.join(realRoot, relDir);
    let dir;
    try {
      dir = opendirSync(fullDir);
    } catch {
      failVerify("site_export_layout_invalid", "cannot open bag subdirectory", relDir || ".");
    }
    let names = [];
    try {
      let dirent;
      while ((dirent = dir.readSync()) !== null) {
        names.push(dirent.name);
      }
    } finally {
      dir.closeSync();
    }
    names.sort();

    for (const name of names) {
      if (!ENTRY_NAME_RE.test(name) || name === "." || name === "..") {
        failVerify("site_export_layout_invalid", `illegal entry name: ${name}`, relDir || ".");
      }
      const rel = relDir === "" ? name : `${relDir}/${name}`;
      const lower = rel.toLowerCase();
      if (seenLower.has(lower)) {
        failVerify("site_export_layout_invalid", "case-colliding entry name", rel);
      }
      seenLower.add(lower);
      if (files.size + dirs.size >= limits.maxEntries) {
        failVerify("site_export_budget_exceeded", "bag entry count exceeds limit", rel);
      }

      const fullEntry = path.join(realRoot, rel);
      const st = lstatOrNull(fullEntry);
      if (!st || st.isSymbolicLink()) {
        failVerify("site_export_entry_unsafe", "symbolic link or missing entry inside bag", rel);
      }
      if (st.isDirectory()) {
        if (!LAYOUT_DIRS.has(rel)) {
          failVerify("site_export_layout_invalid", "unexpected directory in bag", rel);
        }
        if (realpathSync(fullEntry) !== path.join(realRoot, rel)) {
          failVerify("site_export_entry_unsafe", "directory realpath mismatch", rel);
        }
        dirs.set(rel, st);
        visitDir(rel);
        continue;
      }
      if (!st.isFile() || st.nlink !== 1) {
        failVerify("site_export_entry_unsafe", "non-regular file or multiple hardlinks inside bag", rel);
      }
      const allowed = isAllowedBagEntry(rel);
      if (!allowed.ok) {
        if (allowed.reason === "excluded_table") {
          failVerify("site_export_excluded_table", `forbidden excluded table present: ${allowed.tableName}`, rel);
        }
        failVerify("site_export_layout_invalid", `unexpected file in bag: ${rel}`, rel);
      }
      files.set(rel, st);
    }
  }

  visitDir("");

  for (const requiredDir of LAYOUT_DIRS) {
    if (!dirs.has(requiredDir)) {
      failVerify("site_export_layout_invalid", `missing required directory: ${requiredDir}`, requiredDir);
    }
  }
  const requiredBaseFiles = [
    ...TAG_FILES,
    "tagmanifest-sha512.txt",
    "data/site.json",
    "data/users.jsonl",
    "data/media/inventory.json",
  ];
  for (const reqFile of requiredBaseFiles) {
    if (!files.has(reqFile)) {
      failVerify("site_export_layout_invalid", `missing required file: ${reqFile}`, reqFile);
    }
  }

  return { realRoot, files, dirs };
}

function assertDirsUnchanged(realRoot, dirs) {
  for (const [relDir, seen] of dirs) {
    const target = relDir === "" ? realRoot : path.join(realRoot, relDir);
    const nowStat = lstatOrNull(target);
    if (!nowStat || !nowStat.isDirectory() || nowStat.isSymbolicLink()) {
      failVerify("site_export_entry_unsafe", "directory replaced during verification", relDir || ".");
    }
    if (nowStat.dev !== seen.dev || nowStat.ino !== seen.ino || realpathSync(target) !== target) {
      failVerify("site_export_entry_unsafe", "directory identity changed during verification", relDir || ".");
    }
  }
}

function readRegularFileBounded(realRoot, relPath, expectedStats, maxBytes) {
  const fullPath = path.join(realRoot, relPath);
  let fd;
  try {
    fd = openSync(fullPath, constants.O_RDONLY | NOFOLLOW | (constants.O_NONBLOCK ?? 0));
  } catch (err) {
    failVerify("site_export_entry_unsafe", `failed to open ${relPath}: ${err?.code ?? "error"}`, relPath);
  }
  try {
    const stats = fstatSync(fd);
    if (!stats.isFile() || stats.nlink !== 1 || stats.dev !== expectedStats.dev || stats.ino !== expectedStats.ino || stats.size !== expectedStats.size) {
      failVerify("site_export_entry_unsafe", "file identity changed", relPath);
    }
    if (stats.size > maxBytes) {
      failVerify("site_export_budget_exceeded", `file exceeds ${maxBytes} bytes`, relPath);
    }
    const buf = Buffer.allocUnsafe(stats.size);
    let offset = 0;
    while (offset < stats.size) {
      const n = readSync(fd, buf, offset, stats.size - offset, null);
      if (n === 0) failVerify("site_export_entry_unsafe", "unexpected EOF while reading file", relPath);
      offset += n;
    }
    if (readSync(fd, Buffer.allocUnsafe(1), 0, 1, null) !== 0) {
      failVerify("site_export_entry_unsafe", "file grew during verification", relPath);
    }
    return buf;
  } finally {
    try { closeSync(fd); } catch {}
  }
}

function streamHashFile(realRoot, relPath, expectedStats, maxBytes) {
  const fullPath = path.join(realRoot, relPath);
  let fd;
  try {
    fd = openSync(fullPath, constants.O_RDONLY | NOFOLLOW | (constants.O_NONBLOCK ?? 0));
  } catch (err) {
    failVerify("site_export_entry_unsafe", `failed to open ${relPath}: ${err?.code ?? "error"}`, relPath);
  }
  try {
    const stats = fstatSync(fd);
    if (!stats.isFile() || stats.nlink !== 1 || stats.dev !== expectedStats.dev || stats.ino !== expectedStats.ino || stats.size !== expectedStats.size) {
      failVerify("site_export_entry_unsafe", "file identity changed", relPath);
    }
    if (stats.size > maxBytes) {
      failVerify("site_export_budget_exceeded", `file exceeds ${maxBytes} bytes`, relPath);
    }
    const buf = Buffer.allocUnsafe(CHUNK_BYTES);
    const h512 = createHash("sha512");
    const h256 = createHash("sha256");
    let total = 0;
    while (true) {
      const n = readSync(fd, buf, 0, CHUNK_BYTES, null);
      if (n === 0) break;
      total += n;
      if (total > stats.size) failVerify("site_export_entry_unsafe", "file grew during hashing", relPath);
      const slice = buf.subarray(0, n);
      h512.update(slice);
      h256.update(slice);
    }
    if (total !== stats.size) failVerify("site_export_entry_unsafe", "truncated read", relPath);
    return { size: total, sha512: h512.digest("hex"), sha256Base64Url: h256.digest("base64url") };
  } finally {
    try { closeSync(fd); } catch {}
  }
}

function parseChecksumManifestText(rawText, manifestPath) {
  if (rawText === "") failVerify("site_export_manifest_invalid", "empty checksum manifest", manifestPath);
  if (!rawText.endsWith("\n")) {
    failVerify("site_export_manifest_invalid", "checksum manifest missing trailing LF", manifestPath);
  }
  const lines = rawText.slice(0, -1).split("\n");
  const map = new Map();
  for (const line of lines) {
    const m = /^([0-9a-f]{128}) {2}(.+)$/.exec(line);
    if (!m) failVerify("site_export_manifest_invalid", "malformed checksum line", manifestPath);
    const digest = m[1];
    const relPath = m[2];
    if (map.has(relPath)) failVerify("site_export_manifest_invalid", `duplicate checksum entry ${relPath}`, manifestPath);
    map.set(relPath, digest);
  }
  return map;
}

function decodeUtf8Text(bytes, relPath) {
  try {
    return UTF8_DECODER.decode(bytes);
  } catch {
    failVerify("site_export_encoding_invalid", "invalid UTF-8 bytes", relPath);
  }
}

function parseJsonlRecords(rawText, relPath) {
  if (rawText === "") return [];
  if (!rawText.endsWith("\n")) {
    failVerify("site_export_json_invalid", "JSONL file missing trailing LF", relPath);
  }
  const lines = rawText.slice(0, -1).split("\n");
  const records = [];
  for (let i = 0; i < lines.length; i += 1) {
    const parsed = parseJsonSafe(lines[i], `${relPath}:${i + 1}`, relPath);
    if (!isPlainObject(parsed)) {
      failVerify("site_export_record_invalid", `JSONL row ${i + 1} is not an object`, relPath);
    }
    records.push(parsed);
  }
  return records;
}

function checkDigestRef(value, expectedProfile, label, relPath) {
  if (!isPlainObject(value)) {
    failVerify("site_export_digest_invalid", `${label} must be an object`, relPath);
  }
  const keys = Object.keys(value).sort();
  if (keys.length !== 3 || keys[0] !== "algorithm" || keys[1] !== "digest" || keys[2] !== "profile") {
    failVerify("site_export_digest_invalid", `${label} has unexpected keys`, relPath);
  }
  if (value.profile !== expectedProfile || value.algorithm !== "sha-256" || typeof value.digest !== "string" || !SHA256_B64URL_RE.test(value.digest)) {
    failVerify("site_export_digest_invalid", `${label} digest format or profile mismatch`, relPath);
  }
  return value;
}

function verifyTombstone(value, expectedField, relPath) {
  if (!isPlainObject(value)) {
    failVerify("site_export_redaction_invalid", "tombstone must be a JSON object", relPath);
  }
  const keys = Object.keys(value).sort();
  const expected = ["field", "originalDigest", "reasonCode", "redactedAt", "redactionRecordId", "schema"];
  if (keys.length !== expected.length || keys.some((k, i) => k !== expected[i])) {
    failVerify("site_export_redaction_invalid", "tombstone keys do not match closed schema", relPath);
  }
  if (value.schema !== REDACTED_TOMBSTONE_SCHEMA || value.field !== expectedField) {
    failVerify("site_export_redaction_invalid", "tombstone schema or field mismatch", relPath);
  }
  if (typeof value.redactionRecordId !== "string" || !UUID_V7_RE.test(value.redactionRecordId)) {
    failVerify("site_export_redaction_invalid", "tombstone redactionRecordId must be UUID v7", relPath);
  }
  if (typeof value.redactedAt !== "string" || value.redactedAt.length === 0) {
    failVerify("site_export_redaction_invalid", "tombstone redactedAt invalid", relPath);
  }
  if (typeof value.reasonCode !== "string" || value.reasonCode.length === 0) {
    failVerify("site_export_redaction_invalid", "tombstone reasonCode invalid", relPath);
  }
  const expectedProfile = expectedField === "public_content" ? PUBLIC_CONTENT_DIGEST_PROFILE : EVIDENCE_DIGEST_PROFILE;
  const originalDigest = checkDigestRef(value.originalDigest, expectedProfile, `${expectedField}.originalDigest`, relPath);
  return {
    redactionRecordId: value.redactionRecordId,
    originalDigest,
  };
}

function verifyAuditSnapshotTombstone(value, rawJsonString, redactionRecordsById, relPath) {
  if (!isPlainObject(value)) {
    failVerify("site_export_redaction_invalid", "redacted audit snapshot must be an object", relPath);
  }
  const keys = Object.keys(value).sort();
  const expected = ["preRedactionSha256", "reasonCode", "redactedAt", "redactionRecordId", "schema"];
  if (keys.length !== expected.length || keys.some((k, i) => k !== expected[i])) {
    failVerify("site_export_redaction_invalid", "redacted audit snapshot keys do not match closed schema", relPath);
  }
  if (value.schema !== AUDIT_REDACTED_TOMBSTONE_SCHEMA) {
    failVerify("site_export_redaction_invalid", "redacted audit snapshot schema mismatch", relPath);
  }
  if (typeof value.redactionRecordId !== "string" || !UUID_V7_RE.test(value.redactionRecordId)) {
    failVerify("site_export_redaction_invalid", "redacted audit snapshot redactionRecordId must be UUID v7", relPath);
  }
  if (typeof value.preRedactionSha256 !== "string" || !SHA256_B64URL_RE.test(value.preRedactionSha256)) {
    failVerify("site_export_redaction_invalid", "redacted audit snapshot preRedactionSha256 invalid", relPath);
  }
  if (typeof value.redactedAt !== "string" || value.redactedAt.length === 0) {
    failVerify("site_export_redaction_invalid", "redacted audit snapshot redactedAt invalid", relPath);
  }
  if (typeof value.reasonCode !== "string" || value.reasonCode.length === 0) {
    failVerify("site_export_redaction_invalid", "redacted audit snapshot reasonCode invalid", relPath);
  }
  if (canonicalJson(value) !== rawJsonString) {
    failVerify("site_export_json_invalid", "redacted audit snapshot JSON is not RFC 8785 canonical", relPath);
  }
  if (!redactionRecordsById.has(value.redactionRecordId)) {
    failVerify("site_export_redaction_invalid", "redacted audit snapshot lacks redaction_records provenance", relPath);
  }
}

/**
 * Verifies a standalone WebpageX Site Export BagIt directory offline (`ADR-0059` D3).
 * Throws nothing when `{ ok: false }` vs `{ ok: true }` is desired via CLI wrapper;
 * callers can call `verifySiteBagDirectory` which returns `{ ok: true, ... }` or throws `BagVerificationError`.
 */
export function verifySiteBagDirectory(bagDir, options = {}) {
  const limits = {
    maxEntries: options.maxEntries ?? DEFAULT_LIMITS.maxEntries,
    maxBytes: options.maxBytes ?? DEFAULT_LIMITS.maxBytes,
    maxTextFileBytes: options.maxTextFileBytes ?? DEFAULT_LIMITS.maxTextFileBytes,
  };
  if (typeof bagDir !== "string" || bagDir.length === 0) {
    failVerify("invalid_input", "bagDir must be a non-empty path");
  }

  const absDir = path.resolve(bagDir);
  const { realRoot, files, dirs } = walkBagTree(absDir, limits);

  // 1. Tag manifest & tag files
  const tagManifestBytes = readRegularFileBounded(realRoot, "tagmanifest-sha512.txt", files.get("tagmanifest-sha512.txt"), limits.maxTextFileBytes);
  const tagManifestSha512 = sha512Hex(tagManifestBytes);
  const tagChecksums = parseChecksumManifestText(decodeUtf8Text(tagManifestBytes, "tagmanifest-sha512.txt"), "tagmanifest-sha512.txt");
  if (tagChecksums.size !== TAG_FILES.length || TAG_FILES.some(t => !tagChecksums.has(t))) {
    failVerify("site_export_layout_invalid", "tagmanifest-sha512.txt must list exact required tag files", "tagmanifest-sha512.txt");
  }

  const bagitBytes = readRegularFileBounded(realRoot, "bagit.txt", files.get("bagit.txt"), limits.maxTextFileBytes);
  if (sha512Hex(bagitBytes) !== tagChecksums.get("bagit.txt")) {
    failVerify("site_export_checksum_mismatch", "bagit.txt checksum mismatch", "bagit.txt");
  }
  if (decodeUtf8Text(bagitBytes, "bagit.txt") !== BAGIT_TXT_EXACT) {
    failVerify("site_export_manifest_invalid", "bagit.txt declaration mismatch", "bagit.txt");
  }

  const manifestJsonBytes = readRegularFileBounded(realRoot, "webpagex-export.json", files.get("webpagex-export.json"), limits.maxTextFileBytes);
  if (sha512Hex(manifestJsonBytes) !== tagChecksums.get("webpagex-export.json")) {
    failVerify("site_export_checksum_mismatch", "webpagex-export.json checksum mismatch", "webpagex-export.json");
  }
  const manifestText = decodeUtf8Text(manifestJsonBytes, "webpagex-export.json");
  if (!manifestText.endsWith("\n")) failVerify("site_export_manifest_invalid", "webpagex-export.json missing trailing LF", "webpagex-export.json");
  const manifest = parseJsonSafe(manifestText.slice(0, -1), "webpagex-export.json", "webpagex-export.json");
  if (
    !isPlainObject(manifest)
    || manifest.format !== "webpagex.site-export"
    || (manifest.formatVersion !== 1 && manifest.formatVersion !== 2)
    || typeof manifest.exportId !== "string"
    || !UUID_V7_RE.test(manifest.exportId)
    || typeof manifest.siteId !== "string"
    || !UUID_V7_RE.test(manifest.siteId)
    || typeof manifest.createdAt !== "string"
    || !Array.isArray(manifest.recordSets)
    || !isPlainObject(manifest.users)
    || !isPlainObject(manifest.media)
  ) {
    failVerify("site_export_manifest_invalid", "webpagex-export.json failed structural validation", "webpagex-export.json");
  }

  // 2. Payload manifest + every payload file under data/**
  const payloadManifestBytes = readRegularFileBounded(realRoot, "manifest-sha512.txt", files.get("manifest-sha512.txt"), limits.maxTextFileBytes);
  if (sha512Hex(payloadManifestBytes) !== tagChecksums.get("manifest-sha512.txt")) {
    failVerify("site_export_checksum_mismatch", "manifest-sha512.txt checksum mismatch", "manifest-sha512.txt");
  }
  const payloadChecksums = parseChecksumManifestText(decodeUtf8Text(payloadManifestBytes, "manifest-sha512.txt"), "manifest-sha512.txt");

  const actualPayloadFiles = [...files.keys()].filter(rel => rel.startsWith("data/")).sort();
  if (
    actualPayloadFiles.length !== payloadChecksums.size
    || actualPayloadFiles.some(rel => !payloadChecksums.has(rel))
  ) {
    failVerify("site_export_layout_invalid", "payload files differ from manifest-sha512.txt", "manifest-sha512.txt");
  }

  let payloadBytes = 0;
  let mediaFilesTotalSize = 0;
  const payloadTexts = new Map();
  const actualMediaBytes = new Map();

  for (const rel of actualPayloadFiles) {
    const stats = files.get(rel);
    if (payloadBytes + stats.size > limits.maxBytes) {
      failVerify("site_export_budget_exceeded", "cumulative payload exceeds maxBytes", rel);
    }
    payloadBytes += stats.size;

    if (rel.startsWith("data/media/bytes/")) {
      const hashed = streamHashFile(realRoot, rel, stats, limits.maxBytes);
      if (hashed.sha512 !== payloadChecksums.get(rel)) {
        failVerify("site_export_checksum_mismatch", `media byte SHA-512 mismatch for ${rel}`, rel);
      }
      const mediaId = rel.slice("data/media/bytes/".length);
      actualMediaBytes.set(mediaId, { size: hashed.size, digest: hashed.sha256Base64Url });
      mediaFilesTotalSize += hashed.size;
    } else {
      const bytes = readRegularFileBounded(realRoot, rel, stats, limits.maxTextFileBytes);
      if (sha512Hex(bytes) !== payloadChecksums.get(rel)) {
        failVerify("site_export_checksum_mismatch", `checksum mismatch for ${rel}`, rel);
      }
      payloadTexts.set(rel, decodeUtf8Text(bytes, rel));
    }
  }

  // 3. bag-info.txt exact check
  const bagInfoBytes = readRegularFileBounded(realRoot, "bag-info.txt", files.get("bag-info.txt"), limits.maxTextFileBytes);
  if (sha512Hex(bagInfoBytes) !== tagChecksums.get("bag-info.txt")) {
    failVerify("site_export_checksum_mismatch", "bag-info.txt checksum mismatch", "bag-info.txt");
  }
  const expectedBagInfo = `Bagging-Date: ${manifest.createdAt.slice(0, 10)}\nExternal-Identifier: ${manifest.exportId}\nPayload-Oxum: ${payloadBytes}.${actualPayloadFiles.length}\n`;
  if (decodeUtf8Text(bagInfoBytes, "bag-info.txt") !== expectedBagInfo) {
    failVerify("site_export_manifest_invalid", "bag-info.txt Payload-Oxum or identifier mismatch", "bag-info.txt");
  }

  // 4. Exclusions & recordSet completeness
  if (manifest.exclusionsVersion !== INVENTORY_VERSION) {
    failVerify(
      "site_export_inventory_unsupported",
      `exclusionsVersion ${(JSON.stringify(manifest.exclusionsVersion) ?? "missing").slice(0, 64)} is not inventory version ${INVENTORY_VERSION}`,
      "webpagex-export.json",
    );
  }
  const seenRecordSets = new Map();
  for (const [index, entry] of manifest.recordSets.entries()) {
    if (
      !isPlainObject(entry)
      || Object.keys(entry).sort().join() !== "name,records"
      || typeof entry.name !== "string"
      || !Number.isSafeInteger(entry.records)
      || entry.records < 0
    ) {
      failVerify("site_export_manifest_invalid", "invalid recordSets entry", "webpagex-export.json");
    }
    if (EXCLUDED_TABLES.has(entry.name)) {
      failVerify("site_export_excluded_table", `excluded table listed in manifest: ${entry.name}`, "webpagex-export.json");
    }
    if (seenRecordSets.has(entry.name)) {
      failVerify("site_export_manifest_invalid", `duplicate recordSet ${entry.name}`, "webpagex-export.json");
    }
    if (entry.name !== EXPORTED_RECORD_SETS[index]) {
      failVerify(
        "site_export_inventory_mismatch",
        `recordSets[${index}] is ${entry.name}, expected ${EXPORTED_RECORD_SETS[index] ?? "no further record set"}`,
        "webpagex-export.json",
      );
    }
    seenRecordSets.set(entry.name, entry.records);
    const recordPath = `data/records/${entry.name}.jsonl`;
    if (!payloadTexts.has(recordPath)) {
      failVerify("site_export_layout_invalid", `missing recordSet file ${recordPath}`, recordPath);
    }
  }
  if (seenRecordSets.size !== EXPORTED_RECORD_SETS.length) {
    failVerify(
      "site_export_inventory_mismatch",
      `recordSets lists ${seenRecordSets.size} record sets, expected ${EXPORTED_RECORD_SETS.length}`,
      "webpagex-export.json",
    );
  }
  for (const rel of actualPayloadFiles) {
    const m = /^data\/records\/([a-z_]+)\.jsonl$/.exec(rel);
    if (m && !seenRecordSets.has(m[1])) {
      failVerify("site_export_layout_invalid", `unlisted recordSet file ${rel}`, rel);
    }
  }

  const parsedRecords = new Map();
  for (const [tableName, declaredCount] of seenRecordSets) {
    const rel = `data/records/${tableName}.jsonl`;
    const rows = parseJsonlRecords(payloadTexts.get(rel), rel);
    if (rows.length !== declaredCount) {
      failVerify("site_export_count_mismatch", `row count mismatch in ${rel}: declared ${declaredCount}, actual ${rows.length}`, rel);
    }
    parsedRecords.set(tableName, rows);
  }

  const users = parseJsonlRecords(payloadTexts.get("data/users.jsonl"), "data/users.jsonl");
  if (users.length !== manifest.users.records) {
    failVerify("site_export_count_mismatch", "users count mismatch", "data/users.jsonl");
  }

  // 5. Inner SHA-256 media inventory & record alignment (`ADR-0059` D3)
  const inventoryText = payloadTexts.get("data/media/inventory.json");
  if (!inventoryText.endsWith("\n")) failVerify("site_export_media_invalid", "inventory.json missing trailing LF", "data/media/inventory.json");
  const inventory = parseJsonSafe(inventoryText.slice(0, -1), "data/media/inventory.json", "data/media/inventory.json");
  if (!Array.isArray(inventory)) failVerify("site_export_media_invalid", "inventory must be array", "data/media/inventory.json");
  if (inventory.length !== actualMediaBytes.size || inventory.length !== manifest.media.items || mediaFilesTotalSize !== manifest.media.bytes) {
    failVerify("site_export_media_mismatch", "media inventory count or total bytes mismatch", "data/media/inventory.json");
  }
  const inventoryById = new Map();
  let mediaVerified = 0;
  for (const item of inventory) {
    if (
      !isPlainObject(item)
      || typeof item.id !== "string"
      || !UUID_V7_RE.test(item.id)
      || !Number.isSafeInteger(item.byteLength)
      || item.byteLength < 0
      || typeof item.bytesDigest !== "string"
      || !SHA256_B64URL_RE.test(item.bytesDigest)
    ) {
      failVerify("site_export_media_invalid", "malformed media inventory item", "data/media/inventory.json");
    }
    if (inventoryById.has(item.id)) failVerify("site_export_media_invalid", "duplicate media id in inventory", "data/media/inventory.json");
    const actual = actualMediaBytes.get(item.id);
    if (!actual || actual.size !== item.byteLength || actual.digest !== item.bytesDigest) {
      failVerify("site_export_media_mismatch", `inner SHA-256 or byte length mismatch for media ${item.id}`, `data/media/bytes/${item.id}`);
    }
    inventoryById.set(item.id, item);
    mediaVerified += 1;
  }
  const mediaRows = parsedRecords.get("media") ?? [];
  const mediaRecordById = new Map();
  for (const mediaRow of mediaRows) {
    if (mediaRow.site_id !== manifest.siteId || typeof mediaRow.media_id !== "string" || mediaRecordById.has(mediaRow.media_id)) {
      failVerify("site_export_media_mismatch", "duplicate or invalid media row in media.jsonl", "data/records/media.jsonl");
    }
    mediaRecordById.set(mediaRow.media_id, mediaRow);
  }
  if (mediaRecordById.size !== inventoryById.size) {
    failVerify("site_export_media_mismatch", "media.jsonl row count disagrees with media inventory", "data/records/media.jsonl");
  }
  for (const [id, item] of inventoryById) {
    const row = mediaRecordById.get(id);
    if (
      !row
      || row.media_type !== item.mediaType
      || row.byte_length !== item.byteLength
      || row.bytes_digest !== item.bytesDigest
    ) {
      failVerify("site_export_media_mismatch", `media record ${id} disagrees with inventory bytes`, "data/records/media.jsonl");
    }
  }

  // 6. Redaction records & inner SHA-256 revision / tombstone provenance (`ADR-0057`, `ADR-0059` D3)
  const redactionRecordsById = new Map();
  const redactionByRevisionId = new Map();
  for (const row of parsedRecords.get("redaction_records") ?? []) {
    if (row.site_id !== manifest.siteId || typeof row.redaction_record_id !== "string" || !UUID_V7_RE.test(row.redaction_record_id)) {
      failVerify("site_export_redaction_invalid", "invalid redaction_record row", "data/records/redaction_records.jsonl");
    }
    if (redactionRecordsById.has(row.redaction_record_id)) {
      failVerify("site_export_redaction_invalid", "duplicate redaction_record_id", "data/records/redaction_records.jsonl");
    }
    redactionRecordsById.set(row.redaction_record_id, row);
    if (row.revision_id !== null && row.revision_id !== undefined) {
      if (typeof row.revision_id !== "string" || redactionByRevisionId.has(row.revision_id)) {
        failVerify("site_export_redaction_invalid", "duplicate or invalid revision_id in redaction_records", "data/records/redaction_records.jsonl");
      }
      redactionByRevisionId.set(row.revision_id, row);
    }
  }

  let revisionsVerified = 0;
  let redactedRevisionsVerified = 0;
  const seenRevisionIds = new Set();

  for (const rev of parsedRecords.get("revisions") ?? []) {
    if (rev.site_id !== manifest.siteId || typeof rev.revision_id !== "string" || !UUID_V7_RE.test(rev.revision_id) || seenRevisionIds.has(rev.revision_id)) {
      failVerify("site_export_record_invalid", "invalid or duplicate revision identifier", "data/records/revisions.jsonl");
    }
    seenRevisionIds.add(rev.revision_id);

    const contentDigest = checkDigestRef(rev.public_content_digest, PUBLIC_CONTENT_DIGEST_PROFILE, "public_content_digest", "data/records/revisions.jsonl");
    const evidenceDigest = checkDigestRef(rev.evidence_digest, EVIDENCE_DIGEST_PROFILE, "evidence_digest", "data/records/revisions.jsonl");

    if (typeof rev.public_content !== "string" || typeof rev.evidence !== "string") {
      failVerify("site_export_record_invalid", "revision public_content and evidence must be canonical strings", "data/records/revisions.jsonl");
    }
    const parsedContent = parseJsonSafe(rev.public_content, "revision.public_content", "data/records/revisions.jsonl");
    const parsedEvidence = parseJsonSafe(rev.evidence, "revision.evidence", "data/records/revisions.jsonl");
    if (!isPlainObject(parsedContent) || !isPlainObject(parsedEvidence)) {
      failVerify("site_export_record_invalid", "revision public_content and evidence must decode to objects", "data/records/revisions.jsonl");
    }
    const canonContent = canonicalJson(parsedContent);
    const canonEvidence = canonicalJson(parsedEvidence);
    if (canonContent !== rev.public_content || canonEvidence !== rev.evidence) {
      failVerify("site_export_json_invalid", `revision ${rev.revision_id} JSON strings are not RFC 8785 canonical`, "data/records/revisions.jsonl");
    }

    if (
      parsedContent.schema === REDACTED_TOMBSTONE_SCHEMA
      || parsedEvidence.schema === REDACTED_TOMBSTONE_SCHEMA
    ) {
      const pcTomb = verifyTombstone(parsedContent, "public_content", "data/records/revisions.jsonl");
      const evTomb = verifyTombstone(parsedEvidence, "evidence", "data/records/revisions.jsonl");
      if (rev.title !== REDACTED_TITLE_SENTINEL) {
        failVerify("site_export_redaction_invalid", `redacted revision ${rev.revision_id} must carry redacted title sentinel`, "data/records/revisions.jsonl");
      }
      if (pcTomb.redactionRecordId !== evTomb.redactionRecordId) {
        failVerify("site_export_redaction_invalid", "tombstone redactionRecordId mismatch across fields", "data/records/revisions.jsonl");
      }
      if (
        canonicalJson(pcTomb.originalDigest) !== canonicalJson(contentDigest)
        || canonicalJson(evTomb.originalDigest) !== canonicalJson(evidenceDigest)
      ) {
        failVerify("site_export_redaction_invalid", "tombstone originalDigest does not match row digest", "data/records/revisions.jsonl");
      }
      const redactionRow = redactionRecordsById.get(pcTomb.redactionRecordId);
      if (
        !redactionRow
        || redactionRow.subject_kind !== "revision"
        || redactionRow.revision_id !== rev.revision_id
        || !isPlainObject(redactionRow.original_public_content_digest)
        || !isPlainObject(redactionRow.original_evidence_digest)
        || canonicalJson(redactionRow.original_public_content_digest) !== canonicalJson(contentDigest)
        || canonicalJson(redactionRow.original_evidence_digest) !== canonicalJson(evidenceDigest)
      ) {
        failVerify("site_export_redaction_invalid", `redacted revision ${rev.revision_id} lacks matching redaction_records provenance`, "data/records/revisions.jsonl");
      }
      redactedRevisionsVerified += 1;
      revisionsVerified += 1;
      continue;
    }

    if (redactionByRevisionId.has(rev.revision_id)) {
      failVerify("site_export_redaction_invalid", `revision ${rev.revision_id} is referenced by redaction_records without tombstone`, "data/records/revisions.jsonl");
    }
    if (sha256Base64Url(canonContent) !== contentDigest.digest) {
      failVerify("site_export_digest_mismatch", `revision ${rev.revision_id} inner public_content SHA-256 digest mismatch`, "data/records/revisions.jsonl");
    }
    if (sha256Base64Url(canonEvidence) !== evidenceDigest.digest) {
      failVerify("site_export_digest_mismatch", `revision ${rev.revision_id} inner evidence SHA-256 digest mismatch`, "data/records/revisions.jsonl");
    }
    if (typeof rev.title !== "string" || rev.title.normalize("NFC").replace(/\r\n?/g, "\n") !== parsedContent.title) {
      failVerify("site_export_record_invalid", `revision ${rev.revision_id} title disagrees with public_content`, "data/records/revisions.jsonl");
    }
    revisionsVerified += 1;
  }

  for (const [revId, row] of redactionByRevisionId) {
    if (row.subject_kind === "revision" && !seenRevisionIds.has(revId)) {
      failVerify("site_export_redaction_invalid", `redaction_records references missing revision ${revId}`, "data/records/redaction_records.jsonl");
    }
  }

  let redactedAuditSnapshotsVerified = 0;
  for (const audit of parsedRecords.get("audit_records") ?? []) {
    if (audit.site_id !== manifest.siteId || typeof audit.input_snapshot !== "string" || typeof audit.result_snapshot !== "string") {
      failVerify("site_export_record_invalid", "invalid audit_records row or snapshot type", "data/records/audit_records.jsonl");
    }
    const inputObj = parseJsonSafe(audit.input_snapshot, "audit.input_snapshot", "data/records/audit_records.jsonl");
    const resultObj = parseJsonSafe(audit.result_snapshot, "audit.result_snapshot", "data/records/audit_records.jsonl");
    if (isPlainObject(inputObj) && inputObj.schema === AUDIT_REDACTED_TOMBSTONE_SCHEMA) {
      verifyAuditSnapshotTombstone(inputObj, audit.input_snapshot, redactionRecordsById, "data/records/audit_records.jsonl");
      redactedAuditSnapshotsVerified += 1;
    }
    if (isPlainObject(resultObj) && resultObj.schema === AUDIT_REDACTED_TOMBSTONE_SCHEMA) {
      verifyAuditSnapshotTombstone(resultObj, audit.result_snapshot, redactionRecordsById, "data/records/audit_records.jsonl");
      redactedAuditSnapshotsVerified += 1;
    }
  }

  // 7. Optional S3 completion marker verification (`sync-complete.json`)
  let syncMarkerVerified = false;
  if (files.has(SYNC_MARKER_FILE)) {
    const markerBytes = readRegularFileBounded(realRoot, SYNC_MARKER_FILE, files.get(SYNC_MARKER_FILE), limits.maxTextFileBytes);
    const markerText = decodeUtf8Text(markerBytes, SYNC_MARKER_FILE);
    if (!markerText.endsWith("\n")) {
      failVerify("site_export_sync_marker_invalid", "sync-complete.json missing trailing LF", SYNC_MARKER_FILE);
    }
    const marker = parseJsonSafe(markerText.slice(0, -1), SYNC_MARKER_FILE, SYNC_MARKER_FILE);
    let bagTotalBytes = 0;
    let bagFileCount = 0;
    for (const [rel, stats] of files) {
      if (rel === SYNC_MARKER_FILE) continue;
      bagFileCount += 1;
      bagTotalBytes += stats.size;
    }
    const markerKeys = isPlainObject(marker) ? Object.keys(marker).sort() : [];
    const expectedMarkerKeys = [
      "bagFormatVersion",
      "exportCreatedAt",
      "exportId",
      "fileCount",
      "manifestSha512",
      "schema",
      "siteId",
      "totalBytes",
    ];
    if (
      !isPlainObject(marker)
      || markerKeys.length !== expectedMarkerKeys.length
      || markerKeys.some((k, idx) => k !== expectedMarkerKeys[idx])
      || marker.schema !== "wpx.bagit-sync-complete.v1"
      || marker.exportId !== manifest.exportId
      || marker.siteId !== manifest.siteId
      || marker.bagFormatVersion !== manifest.formatVersion
      || marker.exportCreatedAt !== manifest.createdAt
      || marker.manifestSha512 !== tagManifestSha512
      || marker.fileCount !== bagFileCount
      || marker.totalBytes !== bagTotalBytes
      || `${canonicalJson(marker)}\n` !== markerText
    ) {
      failVerify("site_export_sync_marker_invalid", "sync-complete.json disagrees with BagIt archive", SYNC_MARKER_FILE);
    }
    syncMarkerVerified = true;
  }

  assertDirsUnchanged(realRoot, dirs);

  const totalFiles = [...files.keys()].filter(k => k !== SYNC_MARKER_FILE).length;
  let totalBytes = 0;
  for (const [rel, stats] of files) {
    if (rel !== SYNC_MARKER_FILE) totalBytes += stats.size;
  }

  return {
    ok: true,
    siteId: manifest.siteId,
    exportId: manifest.exportId,
    formatVersion: manifest.formatVersion,
    manifestSha512: tagManifestSha512,
    totalFiles,
    totalBytes,
    mediaVerified,
    revisionsVerified,
    redactedRevisionsVerified,
    redactedAuditSnapshotsVerified,
    syncMarkerVerified,
  };
}

function parseCliArgs(argv) {
  let bagDir = null;
  let json = false;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--json") {
      json = true;
      continue;
    }
    if (arg === "--bag-dir") {
      const next = argv[i + 1];
      if (!next) throw new Error("missing value for --bag-dir");
      bagDir = next;
      i += 1;
      continue;
    }
    if (arg.startsWith("--bag-dir=")) {
      bagDir = arg.slice("--bag-dir=".length);
      continue;
    }
    if (arg === "--help" || arg === "-h") {
      return { help: true, json };
    }
    throw new Error(`unknown argument: ${arg}`);
  }
  return { help: false, bagDir, json };
}

function main() {
  let args;
  try {
    args = parseCliArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`${err.message}\n`);
    process.exit(2);
  }
  if (args.help || !args.bagDir) {
    process.stdout.write("Usage: verify-site-bag.mjs --bag-dir <path> [--json]\n");
    process.exit(args.help ? 0 : 2);
  }

  try {
    const result = verifySiteBagDirectory(args.bagDir);
    if (args.json) {
      process.stdout.write(`${JSON.stringify(result)}\n`);
    } else {
      process.stdout.write(
        `BAGIT_VERIFY_OK site=${result.siteId} export=${result.exportId} files=${result.totalFiles} media=${result.mediaVerified} revisions=${result.revisionsVerified} redacted=${result.redactedRevisionsVerified} syncMarker=${result.syncMarkerVerified}\n`,
      );
    }
    process.exit(0);
  } catch (err) {
    const failure = err instanceof BagVerificationError
      ? { ok: false, code: err.code, detail: err.detail, path: err.entryPath }
      : { ok: false, code: "verify_error", detail: err instanceof Error ? err.message : String(err), path: null };
    if (args.json) {
      process.stdout.write(`${JSON.stringify(failure)}\n`);
    } else {
      process.stderr.write(`BAGIT_VERIFY_FAILED code=${failure.code} detail=${failure.detail ?? ""} path=${failure.path ?? ""}\n`);
    }
    process.exit(1);
  }
}

/**
 * Whether this file is the program Node was started with. `import.meta.main`
 * settles it where Node has it. Otherwise both paths are resolved through
 * symbolic links, because an npm bin is a link to this file and a plain path
 * comparison would skip the CLI and exit 0 without checking anything.
 */
function isCliEntry() {
  if (import.meta.main !== undefined) return import.meta.main;
  if (!process.argv[1]) return false;
  try {
    return realpathSync(process.argv[1]) === realpathSync(new URL(import.meta.url));
  } catch {
    return false;
  }
}

if (isCliEntry()) {
  main();
}
