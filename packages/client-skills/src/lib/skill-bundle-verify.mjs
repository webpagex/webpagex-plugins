// Standalone zero-credential, zero-core-import offline verifier library for
// immutable Client Skill bundles (`wpx.skill-bundle.v1`, ADR-0055, ADR-0059 D1).
// Re-implements only the public wire/filesystem contracts over Node built-ins
// and `./wpx-contracts.mjs` with exact parity to WebpageX core's release readers.

import { createHash, randomBytes } from "node:crypto";
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  opendirSync,
  readSync,
  realpathSync,
  renameSync,
  rmSync,
  writeSync,
} from "node:fs";
import path from "node:path";
import process from "node:process";
import {
  ADVISORIES_FILE,
  ARTIFACT_DIGEST_PROFILES,
  CATALOG_METADATA_DIGEST_PROFILES,
  DSSE_PAYLOAD_TYPE_CATALOG_ADVISORIES,
  DSSE_PAYLOAD_TYPE_CATALOG_INDEX,
  DSSE_PAYLOAD_TYPE_CATALOG_SNAPSHOT,
  DSSE_PAYLOAD_TYPE_CATALOG_TRUST_ROOT,
  DSSE_PAYLOAD_TYPE_SKILL_BUNDLE,
  INDEX_FILE,
  SIGNATURE_PROFILE_DSSE_ED25519_JCS,
  SKILL_BAGIT_TXT,
  SKILL_MANIFEST_RELATIVE_PATH,
  SNAPSHOT_FILE,
  SUPPORTED_SKILL_BUNDLE_FORMAT,
  TRUST_ROOT_FILE,
  addSeconds,
  canonicalInstant,
  canonicalJson,
  closedRecord,
  compareCodePoints,
  ed25519PublicKeyFromRaw,
  exactRecord,
  fromBase64Url,
  integerWithin,
  isNormalizedPayloadPath,
  isValidKeyId,
  normalizeCollisionKey,
  parseArtifactId,
  parseDigestRef,
  parseSemVer,
  parseSemverRange,
  satisfiesPcvRange,
  satisfiesSemverRange,
  textWithin,
  validateAdvisoryRecord,
  validateArtifactRecord,
  validateSkillManifest,
  validateTrustRoot,
  verifyDsseEnvelopeDetailed,
} from "./wpx-contracts.mjs";

export const DEFAULT_MAX_CATALOG_ENVELOPE_BYTES = 2 * 1024 * 1024;
export const MAX_ALLOWED_CATALOG_ENVELOPE_BYTES = 16 * 1024 * 1024;
export const DEFAULT_MAX_TRUST_ANCHOR_BYTES = 65_536;
export const DEFAULT_CATALOG_MAX_CLOCK_SKEW_SECONDS = 300;
export const DEFAULT_CATALOG_MAX_SNAPSHOT_AGE_SECONDS = 7 * 24 * 60 * 60;

const MAX_ARTIFACT_RECORDS = 5000;
const MAX_ADVISORY_RECORDS = 5000;
const MAX_CATALOG_BYTES = 16_777_216;
const MAX_ATTESTATION_FILES = 1024;
const MAX_PAYLOAD_FILE_BYTES = 16 * 1024 * 1024;

const DIGEST43_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const SHA512_HEX_PATTERN = /^[0-9a-f]{128}$/;
const SHA512_MANIFEST_LINE_PATTERN = /^([0-9a-f]{128}) {2}([A-Za-z0-9._/-]+)$/;

export const SKILL_BUNDLE_TOP_LEVEL_FILES = Object.freeze([
  "bagit.txt",
  "bundle.dsse.json",
  "manifest-sha512.txt",
  "tagmanifest-sha512.txt",
]);

export const DEFAULT_SKILL_BUNDLE_LIMITS = Object.freeze({
  maxFiles: 256,
  maxEntries: 512,
  maxFileBytes: 2 * 1024 * 1024,
  maxTotalBytes: 16 * 1024 * 1024,
  maxManifestBytes: 2 * 1024 * 1024,
  maxDepth: 8,
  maxPathBytes: 255,
});

const LIMIT_CAPS = Object.freeze({
  maxFiles: 1024,
  maxEntries: 2048,
  maxFileBytes: 16 * 1024 * 1024,
  maxTotalBytes: 64 * 1024 * 1024,
  maxManifestBytes: 8 * 1024 * 1024,
  maxDepth: 16,
  maxPathBytes: 255,
});

const TOP_LEVEL_FILES_SET = new Set(SKILL_BUNDLE_TOP_LEVEL_FILES);
const NOFOLLOW = constants.O_NOFOLLOW ?? 0;
const utf8Fatal = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

const AXIS_BY_CODE = Object.freeze({
  skill_incompatible_pcv: "pcv",
  skill_incompatible_client_host: "client_host",
  skill_incompatible_mcp_profile: "mcp_profile",
  skill_incompatible_required_abilities: "required_abilities",
  skill_incompatible_bundle_format: "bundle_format",
  skill_incompatible_signature_profile: "signature_profile",
});

function ok(value) {
  return { ok: true, value };
}

function fail(code) {
  return { ok: false, code };
}

export function skillCompatibilityAxisForError(code) {
  return typeof code === "string" && Object.hasOwn(AXIS_BY_CODE, code) ? AXIS_BY_CODE[code] : undefined;
}

function sha512Hex(bytes) {
  return createHash("sha512").update(bytes).digest("hex");
}

function sha256Base64Url(bytes) {
  return createHash("sha256").update(bytes).digest("base64url");
}

function fileIdentity(stats) {
  return Object.freeze({
    dev: BigInt(stats.dev),
    ino: BigInt(stats.ino),
    mode: stats.mode,
    size: BigInt(stats.size),
    nlink: BigInt(stats.nlink),
  });
}

function sameIdentity(left, right) {
  return (
    left.dev === right.dev
    && left.ino === right.ino
    && left.mode === right.mode
    && left.size === right.size
    && left.nlink === right.nlink
  );
}

function isValidTrustedKeyEntry(key) {
  if (key === null || typeof key !== "object" || Array.isArray(key)) return false;
  if (!isValidKeyId(key.keyId) || !textWithin(key.publicKeyBase64Url, 43, 43) || !DIGEST43_PATTERN.test(key.publicKeyBase64Url)) {
    return false;
  }
  return ed25519PublicKeyFromRaw(key.publicKeyBase64Url) !== null;
}

/**
 * Reads a detached release metadata file with core's `readReleaseRecord` custody
 * invariants: regular, non-symlink, single link, not group/world writable,
 * symlink-free parent dir, bounded allocation, and before/fd/after identity pin.
 */
function readReleaseRecordBytes(absolute, maxBytes) {
  if (!integerWithin(maxBytes, 1, MAX_CATALOG_BYTES) || !path.isAbsolute(absolute)) {
    throw new Error("release_record_invalid");
  }
  const before = lstatSync(absolute);
  if (
    !before.isFile()
    || before.isSymbolicLink()
    || before.nlink !== 1
    || (before.mode & 0o022) !== 0
    || !Number.isSafeInteger(before.size)
    || before.size < 0
    || before.size > maxBytes
    || realpathSync(path.dirname(absolute)) !== path.dirname(absolute)
  ) {
    throw new Error("release_file_invalid");
  }
  const beforeId = fileIdentity(before);
  const fd = openSync(absolute, constants.O_RDONLY | NOFOLLOW | (constants.O_NONBLOCK ?? 0));
  try {
    const opened = fstatSync(fd);
    if (!opened.isFile() || !sameIdentity(beforeId, fileIdentity(opened))) {
      throw new Error("release_file_invalid");
    }
    const bytes = Buffer.alloc(before.size + 1);
    let retained = 0;
    while (retained < bytes.length) {
      const n = readSync(fd, bytes, retained, bytes.length - retained, null);
      if (n === 0) break;
      retained += n;
    }
    if (
      retained !== before.size
      || !sameIdentity(beforeId, fileIdentity(fstatSync(fd)))
      || !sameIdentity(beforeId, fileIdentity(lstatSync(absolute)))
    ) {
      throw new Error("release_file_invalid");
    }
    return bytes.subarray(0, retained);
  } finally {
    closeSync(fd);
  }
}

/**
 * Bounded descriptor read refusing symlinks, hardlinks, group/world-writable
 * bits, executable bits, and concurrent file identity drift.
 */
function readRegularNonExecFile(absolute, maxBytes, expected) {
  let before;
  try {
    before = lstatSync(absolute);
  } catch {
    return fail("skill_inventory_invalid");
  }
  if (before.isSymbolicLink() || !before.isFile()) return fail("skill_entry_type_invalid");
  if (before.nlink !== 1) return fail("skill_hardlink_invalid");
  if ((before.mode & 0o022) !== 0) return fail("skill_file_mode_invalid");
  if ((before.mode & 0o111) !== 0) return fail("skill_executable_bit_forbidden");
  if (!Number.isSafeInteger(before.size) || before.size < 0 || before.size > maxBytes) {
    return fail("skill_limits_exceeded");
  }
  const dir = path.dirname(absolute);
  try {
    if (realpathSync(dir) !== dir) return fail("skill_entry_type_invalid");
  } catch {
    return fail("skill_root_invalid");
  }
  const beforeId = fileIdentity(before);
  if (expected && !sameIdentity(expected, beforeId)) return fail("skill_inventory_invalid");

  let fd;
  try {
    fd = openSync(absolute, constants.O_RDONLY | NOFOLLOW | (constants.O_NONBLOCK ?? 0));
  } catch {
    return fail("skill_inventory_invalid");
  }
  try {
    const opened = fstatSync(fd);
    if (!opened.isFile() || !sameIdentity(beforeId, fileIdentity(opened))) {
      return fail("skill_inventory_invalid");
    }
    const buf = Buffer.alloc(before.size + 1);
    let offset = 0;
    while (offset < buf.length) {
      const n = readSync(fd, buf, offset, buf.length - offset, null);
      if (n === 0) break;
      offset += n;
    }
    if (
      offset !== before.size
      || !sameIdentity(beforeId, fileIdentity(fstatSync(fd)))
      || !sameIdentity(beforeId, fileIdentity(lstatSync(absolute)))
    ) {
      return fail("skill_inventory_invalid");
    }
    return ok(buf.subarray(0, offset));
  } catch {
    return fail("skill_inventory_invalid");
  } finally {
    closeSync(fd);
  }
}

export function parseCatalogTrustAnchorConfig(value) {
  if (
    !closedRecord(
      value,
      ["rootKeys", "threshold", "minRootVersion", "minSnapshotVersion"],
      ["maxClockSkewSeconds", "maxSnapshotAgeSeconds"],
    )
  ) {
    return fail("catalog_trust_anchor_invalid");
  }
  if (!Array.isArray(value.rootKeys) || value.rootKeys.length < 1 || value.rootKeys.length > 8) {
    return fail("catalog_trust_anchor_invalid");
  }
  if (!integerWithin(value.threshold, 1, value.rootKeys.length)) return fail("catalog_trust_anchor_invalid");
  if (!integerWithin(value.minRootVersion, 1, Number.MAX_SAFE_INTEGER)) return fail("catalog_trust_anchor_invalid");
  if (!integerWithin(value.minSnapshotVersion, 0, Number.MAX_SAFE_INTEGER)) return fail("catalog_trust_anchor_invalid");

  let maxClockSkewSeconds;
  if (Object.hasOwn(value, "maxClockSkewSeconds")) {
    if (!integerWithin(value.maxClockSkewSeconds, 0, 3600)) return fail("catalog_trust_anchor_invalid");
    maxClockSkewSeconds = value.maxClockSkewSeconds;
  }
  let maxSnapshotAgeSeconds;
  if (Object.hasOwn(value, "maxSnapshotAgeSeconds")) {
    if (!integerWithin(value.maxSnapshotAgeSeconds, 60, 2_592_000)) return fail("catalog_trust_anchor_invalid");
    maxSnapshotAgeSeconds = value.maxSnapshotAgeSeconds;
  }

  const seenKeyIds = new Set();
  const seenPublicKeys = new Set();
  const rootKeys = [];
  for (const rawKey of value.rootKeys) {
    if (!exactRecord(rawKey, ["keyId", "publicKeyBase64Url"]) || !isValidTrustedKeyEntry(rawKey)) {
      return fail("catalog_trust_anchor_invalid");
    }
    if (seenKeyIds.has(rawKey.keyId) || seenPublicKeys.has(rawKey.publicKeyBase64Url)) {
      return fail("catalog_trust_anchor_invalid");
    }
    seenKeyIds.add(rawKey.keyId);
    seenPublicKeys.add(rawKey.publicKeyBase64Url);
    rootKeys.push(Object.freeze({
      keyId: rawKey.keyId,
      publicKeyBase64Url: rawKey.publicKeyBase64Url,
    }));
  }

  return ok(Object.freeze({
    rootKeys: Object.freeze(rootKeys),
    threshold: value.threshold,
    minRootVersion: value.minRootVersion,
    minSnapshotVersion: value.minSnapshotVersion,
    ...(maxClockSkewSeconds !== undefined ? { maxClockSkewSeconds } : {}),
    ...(maxSnapshotAgeSeconds !== undefined ? { maxSnapshotAgeSeconds } : {}),
  }));
}

export function readCatalogTrustAnchorFile(filePath, maxBytes = DEFAULT_MAX_TRUST_ANCHOR_BYTES) {
  if (
    typeof filePath !== "string"
    || filePath.length === 0
    || !path.isAbsolute(filePath)
    || path.resolve(filePath) !== filePath
    || filePath === path.parse(filePath).root
    || !integerWithin(maxBytes, 1, 1_048_576)
  ) {
    return fail("catalog_trust_anchor_file_invalid");
  }
  let bytes;
  try {
    bytes = readReleaseRecordBytes(filePath, maxBytes);
  } catch {
    return fail("catalog_trust_anchor_file_invalid");
  }
  let parsed;
  try {
    parsed = JSON.parse(utf8Fatal.decode(bytes));
  } catch {
    return fail("catalog_trust_anchor_invalid");
  }
  return parseCatalogTrustAnchorConfig(parsed);
}

function freezeKeyDescriptor(descriptor) {
  return Object.freeze({
    keyId: descriptor.keyId,
    algorithm: "ed25519",
    publicKeyBase64Url: descriptor.publicKeyBase64Url,
    notBefore: descriptor.notBefore,
    expiresAt: descriptor.expiresAt,
    revoked: descriptor.revoked,
  });
}

function parseCatalogTrustRoot(value) {
  if (!validateTrustRoot(value)) return null;
  return Object.freeze({
    schemaVersion: 1,
    rootVersion: value.rootVersion,
    issuedAt: value.issuedAt,
    expiresAt: value.expiresAt,
    rootThreshold: value.rootThreshold,
    rootKeys: Object.freeze(value.rootKeys.map(freezeKeyDescriptor)),
    catalogSigningThreshold: value.catalogSigningThreshold,
    catalogSigningKeys: Object.freeze(value.catalogSigningKeys.map(freezeKeyDescriptor)),
  });
}

function parseMetadataDigestEntry(value, expectedProfile) {
  if (!exactRecord(value, ["sha256", "byteLength"])) return null;
  const sha256 = parseDigestRef(value.sha256, expectedProfile);
  if (!sha256 || !integerWithin(value.byteLength, 2, MAX_CATALOG_BYTES)) return null;
  return Object.freeze({
    sha256: Object.freeze(sha256),
    byteLength: value.byteLength,
  });
}

function parseCatalogSnapshot(value) {
  if (!exactRecord(value, ["schemaVersion", "rootVersion", "snapshotVersion", "issuedAt", "expiresAt", "index", "advisories"])) {
    return null;
  }
  if (
    value.schemaVersion !== 1
    || !integerWithin(value.rootVersion, 1, Number.MAX_SAFE_INTEGER)
    || !integerWithin(value.snapshotVersion, 1, Number.MAX_SAFE_INTEGER)
    || !canonicalInstant(value.issuedAt)
    || !canonicalInstant(value.expiresAt)
    || value.expiresAt <= value.issuedAt
  ) {
    return null;
  }
  const index = parseMetadataDigestEntry(value.index, CATALOG_METADATA_DIGEST_PROFILES.index);
  const advisories = parseMetadataDigestEntry(value.advisories, CATALOG_METADATA_DIGEST_PROFILES.advisories);
  if (!index || !advisories) return null;
  return Object.freeze({
    schemaVersion: 1,
    rootVersion: value.rootVersion,
    snapshotVersion: value.snapshotVersion,
    issuedAt: value.issuedAt,
    expiresAt: value.expiresAt,
    index,
    advisories,
  });
}

function freezeArtifactCompatibility(kind, compat) {
  if (kind === "plugin") {
    return Object.freeze({
      pcvRange: compat.pcvRange,
      platformApi: Object.freeze({ min: compat.platformApi.min, max: compat.platformApi.max }),
      protocol: compat.protocol,
      runtime: Object.freeze({ name: compat.runtime.name, major: compat.runtime.major }),
      configVersion: compat.configVersion,
      ...(Object.hasOwn(compat, "brokerProfile") ? { brokerProfile: compat.brokerProfile } : {}),
      taskTypes: Object.freeze(compat.taskTypes.map(t => Object.freeze({ taskType: t.taskType, taskTypeVersion: t.taskTypeVersion }))),
    });
  }
  if (kind === "theme") {
    return Object.freeze({
      pcv: compat.pcv,
      themeApiVersion: compat.themeApiVersion,
      publicProjectionSchema: compat.publicProjectionSchema,
      bodyFormat: compat.bodyFormat,
      buildContract: compat.buildContract,
    });
  }
  return Object.freeze({
    pcvRange: compat.pcvRange,
    clientHost: compat.clientHost,
    mcpProfile: compat.mcpProfile,
    requiredAbilities: Object.freeze(compat.requiredAbilities.map(a => Object.freeze({ abilityId: a.abilityId, schemaVersion: a.schemaVersion }))),
    bundleFormat: compat.bundleFormat,
    signatureProfile: compat.signatureProfile,
  });
}

function parseCatalogIndex(value) {
  if (!exactRecord(value, ["schemaVersion", "catalogVersion", "generatedAt", "artifacts"])) return null;
  if (
    value.schemaVersion !== 1
    || !integerWithin(value.catalogVersion, 1, Number.MAX_SAFE_INTEGER)
    || !canonicalInstant(value.generatedAt)
    || !Array.isArray(value.artifacts)
    || value.artifacts.length > MAX_ARTIFACT_RECORDS
  ) {
    return null;
  }
  const seenVersions = new Set();
  const seenDigests = new Set();
  const artifacts = [];
  for (const item of value.artifacts) {
    if (validateArtifactRecord(item) !== null) return null;
    const versionKey = `${item.kind}:${item.id}@${item.version}`;
    const digestKey = `${item.kind}:${item.digestRef.digest}`;
    if (seenVersions.has(versionKey) || seenDigests.has(digestKey)) return null;
    seenVersions.add(versionKey);
    seenDigests.add(digestKey);
    artifacts.push(Object.freeze({
      kind: item.kind,
      id: item.id,
      version: item.version,
      publishedAt: item.publishedAt,
      digestRef: Object.freeze({ ...item.digestRef }),
      compatibility: freezeArtifactCompatibility(item.kind, item.compatibility),
      ...(Object.hasOwn(item, "distribution")
        ? {
          distribution: Object.freeze({
            ...(Object.hasOwn(item.distribution, "downloadUrl") ? { downloadUrl: item.distribution.downloadUrl } : {}),
            ...(Object.hasOwn(item.distribution, "bundleByteLength") ? { bundleByteLength: item.distribution.bundleByteLength } : {}),
          }),
        }
        : {}),
    }));
  }
  return Object.freeze({
    schemaVersion: 1,
    catalogVersion: value.catalogVersion,
    generatedAt: value.generatedAt,
    artifacts: Object.freeze(artifacts),
  });
}

function parseCatalogAdvisories(value) {
  if (!exactRecord(value, ["schemaVersion", "catalogVersion", "generatedAt", "advisories"])) return null;
  if (
    value.schemaVersion !== 1
    || !integerWithin(value.catalogVersion, 1, Number.MAX_SAFE_INTEGER)
    || !canonicalInstant(value.generatedAt)
    || !Array.isArray(value.advisories)
    || value.advisories.length > MAX_ADVISORY_RECORDS
  ) {
    return null;
  }
  const seenIds = new Set();
  const advisories = [];
  for (const item of value.advisories) {
    if (validateAdvisoryRecord(item) !== null) return null;
    if (seenIds.has(item.advisoryId)) return null;
    seenIds.add(item.advisoryId);
    advisories.push(Object.freeze({
      advisoryId: item.advisoryId,
      kind: item.kind,
      artifactId: item.artifactId,
      severity: item.severity,
      action: item.action,
      issuedAt: item.issuedAt,
      reason: item.reason,
      ...(Object.hasOwn(item, "affectedVersionRange") ? { affectedVersionRange: item.affectedVersionRange } : {}),
      ...(Object.hasOwn(item, "affectedDigests")
        ? { affectedDigests: Object.freeze(item.affectedDigests.map(d => Object.freeze({ ...d }))) }
        : {}),
    }));
  }
  return Object.freeze({
    schemaVersion: 1,
    catalogVersion: value.catalogVersion,
    generatedAt: value.generatedAt,
    advisories: Object.freeze(advisories),
  });
}

function activeKeysAt(keys, now) {
  return keys
    .filter(k => !k.revoked && k.notBefore <= now && now <= k.expiresAt)
    .map(k => ({ keyId: k.keyId, publicKeyBase64Url: k.publicKeyBase64Url }));
}

function validateAnchor(anchor) {
  if (anchor === null || typeof anchor !== "object" || Array.isArray(anchor)) return null;
  if (!canonicalInstant(anchor.now)) return null;
  if (!Array.isArray(anchor.rootKeys) || anchor.rootKeys.length < 1 || anchor.rootKeys.length > 8) return null;
  if (!integerWithin(anchor.threshold, 1, anchor.rootKeys.length)) return null;
  if (!integerWithin(anchor.minRootVersion, 1, Number.MAX_SAFE_INTEGER)) return null;
  if (!integerWithin(anchor.minSnapshotVersion, 0, Number.MAX_SAFE_INTEGER)) return null;

  const skewSeconds = anchor.maxClockSkewSeconds ?? DEFAULT_CATALOG_MAX_CLOCK_SKEW_SECONDS;
  const maxSnapshotAgeSeconds = anchor.maxSnapshotAgeSeconds ?? DEFAULT_CATALOG_MAX_SNAPSHOT_AGE_SECONDS;
  if (!integerWithin(skewSeconds, 0, 3600) || !integerWithin(maxSnapshotAgeSeconds, 60, 2_592_000)) return null;

  const seenKeyIds = new Set();
  const seenPublicKeys = new Set();
  for (const key of anchor.rootKeys) {
    if (!isValidTrustedKeyEntry(key) || seenKeyIds.has(key.keyId) || seenPublicKeys.has(key.publicKeyBase64Url)) {
      return null;
    }
    seenKeyIds.add(key.keyId);
    seenPublicKeys.add(key.publicKeyBase64Url);
  }
  return { skewSeconds, maxSnapshotAgeSeconds };
}

function mapDsseError(code, signatureCode, invalidCode) {
  if (code === "dsse_signature_invalid" || code === "dsse_trust_configuration_invalid") {
    return signatureCode;
  }
  return invalidCode;
}

function readEnvelopeFile(root, file, maxBytes) {
  let bytes;
  try {
    bytes = readReleaseRecordBytes(path.join(root, file), maxBytes);
  } catch {
    return fail("catalog_file_invalid");
  }
  try {
    return ok(JSON.parse(utf8Fatal.decode(bytes)));
  } catch {
    return fail("catalog_file_json_invalid");
  }
}

export function readSignedCatalogDirectory({ root, anchor, maxEnvelopeBytes }) {
  const maxBytes = maxEnvelopeBytes ?? DEFAULT_MAX_CATALOG_ENVELOPE_BYTES;
  if (!integerWithin(maxBytes, 1, MAX_ALLOWED_CATALOG_ENVELOPE_BYTES)) {
    return fail("catalog_limits_invalid");
  }
  if (typeof root !== "string" || root.length === 0) {
    return fail("catalog_root_invalid");
  }

  const resolvedRoot = path.resolve(root);
  let rootStat;
  try {
    rootStat = lstatSync(resolvedRoot);
  } catch (error) {
    return fail(error?.code === "ENOENT" ? "catalog_root_missing" : "catalog_root_invalid");
  }
  try {
    if (
      !rootStat.isDirectory()
      || rootStat.isSymbolicLink()
      || (rootStat.mode & 0o022) !== 0
      || realpathSync(resolvedRoot) !== resolvedRoot
    ) {
      return fail("catalog_root_invalid");
    }
  } catch {
    return fail("catalog_root_invalid");
  }

  const trustRootEnv = readEnvelopeFile(resolvedRoot, TRUST_ROOT_FILE, maxBytes);
  if (!trustRootEnv.ok) return trustRootEnv;
  const snapshotEnv = readEnvelopeFile(resolvedRoot, SNAPSHOT_FILE, maxBytes);
  if (!snapshotEnv.ok) return snapshotEnv;
  const indexEnv = readEnvelopeFile(resolvedRoot, INDEX_FILE, maxBytes);
  if (!indexEnv.ok) return indexEnv;
  const advisoriesEnv = readEnvelopeFile(resolvedRoot, ADVISORIES_FILE, maxBytes);
  if (!advisoriesEnv.ok) return advisoriesEnv;

  const anchorBounds = validateAnchor(anchor);
  if (!anchorBounds) return fail("catalog_trust_anchor_invalid");
  const { now, rootKeys: anchoredRootKeys, threshold: anchorThreshold, minRootVersion, minSnapshotVersion } = anchor;
  let futureCutoff;
  try {
    futureCutoff = addSeconds(now, anchorBounds.skewSeconds);
  } catch {
    return fail("catalog_trust_anchor_invalid");
  }

  const rootDsse = verifyDsseEnvelopeDetailed(
    trustRootEnv.value,
    DSSE_PAYLOAD_TYPE_CATALOG_TRUST_ROOT,
    anchoredRootKeys,
    anchorThreshold,
  );
  if (!rootDsse.ok) {
    return fail(mapDsseError(rootDsse.code, "catalog_trust_root_signature_invalid", "catalog_trust_root_invalid"));
  }
  const trustRoot = parseCatalogTrustRoot(rootDsse.value.payload);
  if (!trustRoot) return fail("catalog_trust_root_invalid");
  if (trustRoot.rootVersion < minRootVersion) return fail("catalog_root_rollback");
  if (trustRoot.issuedAt > futureCutoff) return fail("catalog_future_timestamp");
  if (now > trustRoot.expiresAt) return fail("catalog_root_expired");

  const activeRootKeys = activeKeysAt(trustRoot.rootKeys, now);
  const selfVerifyRoot = verifyDsseEnvelopeDetailed(
    trustRootEnv.value,
    DSSE_PAYLOAD_TYPE_CATALOG_TRUST_ROOT,
    activeRootKeys,
    trustRoot.rootThreshold,
  );
  if (!selfVerifyRoot.ok) return fail("catalog_trust_root_signature_invalid");

  const activeSigningKeys = activeKeysAt(trustRoot.catalogSigningKeys, now);
  if (activeSigningKeys.length < trustRoot.catalogSigningThreshold) {
    return fail("catalog_signing_key_unavailable");
  }

  const snapshotDsse = verifyDsseEnvelopeDetailed(
    snapshotEnv.value,
    DSSE_PAYLOAD_TYPE_CATALOG_SNAPSHOT,
    activeSigningKeys,
    trustRoot.catalogSigningThreshold,
  );
  if (!snapshotDsse.ok) {
    return fail(mapDsseError(snapshotDsse.code, "catalog_snapshot_signature_invalid", "catalog_snapshot_invalid"));
  }
  const snapshot = parseCatalogSnapshot(snapshotDsse.value.payload);
  if (!snapshot) return fail("catalog_snapshot_invalid");
  if (snapshot.rootVersion !== trustRoot.rootVersion) return fail("catalog_root_version_mismatch");
  if (snapshot.snapshotVersion < minSnapshotVersion) return fail("catalog_snapshot_rollback");
  if (snapshot.issuedAt > futureCutoff) return fail("catalog_future_timestamp");
  const snapshotLifetimeSeconds = (Date.parse(snapshot.expiresAt) - Date.parse(snapshot.issuedAt)) / 1000;
  if (!Number.isFinite(snapshotLifetimeSeconds) || snapshotLifetimeSeconds > anchorBounds.maxSnapshotAgeSeconds) {
    return fail("catalog_snapshot_ttl_exceeded");
  }
  if (now > snapshot.expiresAt) return fail("catalog_snapshot_expired");

  const indexDsse = verifyDsseEnvelopeDetailed(
    indexEnv.value,
    DSSE_PAYLOAD_TYPE_CATALOG_INDEX,
    activeSigningKeys,
    trustRoot.catalogSigningThreshold,
  );
  if (!indexDsse.ok) {
    return fail(mapDsseError(indexDsse.code, "catalog_index_signature_invalid", "catalog_index_invalid"));
  }
  if (
    indexDsse.value.payloadBytes.length !== snapshot.index.byteLength
    || sha256Base64Url(indexDsse.value.payloadBytes) !== snapshot.index.sha256.digest
  ) {
    return fail("catalog_index_digest_mismatch");
  }
  const index = parseCatalogIndex(indexDsse.value.payload);
  if (!index) return fail("catalog_index_invalid");
  if (index.catalogVersion !== snapshot.snapshotVersion) return fail("catalog_version_mismatch");
  if (index.generatedAt > futureCutoff) return fail("catalog_future_timestamp");

  const advisoriesDsse = verifyDsseEnvelopeDetailed(
    advisoriesEnv.value,
    DSSE_PAYLOAD_TYPE_CATALOG_ADVISORIES,
    activeSigningKeys,
    trustRoot.catalogSigningThreshold,
  );
  if (!advisoriesDsse.ok) {
    return fail(mapDsseError(advisoriesDsse.code, "catalog_advisories_signature_invalid", "catalog_advisories_invalid"));
  }
  if (
    advisoriesDsse.value.payloadBytes.length !== snapshot.advisories.byteLength
    || sha256Base64Url(advisoriesDsse.value.payloadBytes) !== snapshot.advisories.sha256.digest
  ) {
    return fail("catalog_advisories_digest_mismatch");
  }
  const advisories = parseCatalogAdvisories(advisoriesDsse.value.payload);
  if (!advisories) return fail("catalog_advisories_invalid");
  if (advisories.catalogVersion !== snapshot.snapshotVersion) return fail("catalog_version_mismatch");
  if (advisories.generatedAt > futureCutoff) return fail("catalog_future_timestamp");

  return ok(Object.freeze({
    trustRoot,
    snapshot,
    index,
    advisories,
    verifiedAt: now,
  }));
}

export function selectCatalogSigningKeysAtPublication(
  catalog,
  publishedAt,
  maxClockSkewSeconds = DEFAULT_CATALOG_MAX_CLOCK_SKEW_SECONDS,
) {
  if (!canonicalInstant(publishedAt) || !integerWithin(maxClockSkewSeconds, 0, 3600)) {
    return fail("catalog_trust_anchor_invalid");
  }
  let futureCutoff;
  try {
    futureCutoff = addSeconds(catalog.verifiedAt, maxClockSkewSeconds);
  } catch {
    return fail("catalog_trust_anchor_invalid");
  }
  if (publishedAt > futureCutoff) {
    return fail("catalog_future_timestamp");
  }
  return ok(Object.freeze(activeKeysAt(catalog.trustRoot.catalogSigningKeys, publishedAt)));
}

export function evaluateArtifactAdvisoryStatus(catalog, subject) {
  const revocations = [];
  const warnings = [];
  const expectedProfile = ARTIFACT_DIGEST_PROFILES[subject.kind];

  for (const advisory of catalog.advisories.advisories) {
    if (advisory.kind !== subject.kind) continue;
    const digestMatch =
      subject.digestRef.profile === expectedProfile
      && advisory.affectedDigests?.some(d => d.profile === expectedProfile && d.digest === subject.digestRef.digest) === true;
    const versionMatch =
      advisory.artifactId === subject.id
      && advisory.affectedVersionRange !== undefined
      && satisfiesSemverRange(subject.version, advisory.affectedVersionRange);

    if (!digestMatch && !versionMatch) continue;
    if (advisory.action === "revoke") revocations.push(advisory);
    else warnings.push(advisory);
  }

  return Object.freeze({
    status: revocations.length > 0 ? "revoked" : warnings.length > 0 ? "advisory_warning" : "clear",
    revocations: Object.freeze(revocations),
    warnings: Object.freeze(warnings),
  });
}

export function parseSkillSha512Manifest(text) {
  if (typeof text !== "string" || text.length === 0 || !text.endsWith("\n")) {
    return fail("skill_bagit_manifest_invalid");
  }
  const checksums = new Map();
  let previous = null;
  for (const line of text.slice(0, -1).split("\n")) {
    const match = SHA512_MANIFEST_LINE_PATTERN.exec(line);
    if (!match) return fail("skill_bagit_manifest_invalid");
    const file = match[2];
    if (file.startsWith("/") || file.endsWith("/") || file.includes("//") || file.split("/").some(s => s === "." || s === "..")) {
      return fail("skill_bagit_manifest_invalid");
    }
    if (previous !== null && compareCodePoints(previous, file) >= 0) {
      return fail("skill_bagit_manifest_invalid");
    }
    checksums.set(file, match[1]);
    previous = file;
  }
  return ok(checksums);
}

export function parseSkillBundleAttestation(value) {
  if (
    !exactRecord(value, [
      "schemaVersion",
      "id",
      "version",
      "bundleFormat",
      "bundleDigestRef",
      "manifestSha512",
      "tagManifestSha512",
      "payloadFiles",
    ])
  ) {
    return fail("skill_attestation_invalid");
  }
  if (value.schemaVersion !== 1) return fail("skill_attestation_invalid");
  const parsedId = parseArtifactId(value.id);
  if (!parsedId || !parseSemVer(value.version)) return fail("skill_attestation_invalid");
  if (value.bundleFormat !== SUPPORTED_SKILL_BUNDLE_FORMAT) return fail("skill_attestation_invalid");

  const bundleDigestRef = parseDigestRef(value.bundleDigestRef, ARTIFACT_DIGEST_PROFILES.skill);
  if (!bundleDigestRef) return fail("skill_attestation_invalid");

  if (typeof value.manifestSha512 !== "string" || !SHA512_HEX_PATTERN.test(value.manifestSha512)) {
    return fail("skill_attestation_invalid");
  }
  if (typeof value.tagManifestSha512 !== "string" || !SHA512_HEX_PATTERN.test(value.tagManifestSha512)) {
    return fail("skill_attestation_invalid");
  }

  if (
    !Array.isArray(value.payloadFiles)
    || value.payloadFiles.length < 2
    || value.payloadFiles.length > MAX_ATTESTATION_FILES
  ) {
    return fail("skill_attestation_invalid");
  }

  const payloadFiles = [];
  const foldedPaths = new Set();
  let previousPath = null;
  let hasManifestFile = false;

  for (const item of value.payloadFiles) {
    if (!exactRecord(item, ["path", "size", "sha256"])) return fail("skill_attestation_invalid");
    if (!isNormalizedPayloadPath(item.path)) return fail("skill_attestation_invalid");
    if (previousPath !== null && compareCodePoints(previousPath, item.path) >= 0) {
      return fail("skill_attestation_invalid");
    }
    const folded = normalizeCollisionKey(item.path);
    if (foldedPaths.has(folded)) return fail("skill_attestation_invalid");
    if (!integerWithin(item.size, 0, MAX_PAYLOAD_FILE_BYTES)) return fail("skill_attestation_invalid");
    if (typeof item.sha256 !== "string" || !DIGEST43_PATTERN.test(item.sha256)) {
      return fail("skill_attestation_invalid");
    }
    const rawSha256 = fromBase64Url(item.sha256);
    if (!rawSha256 || rawSha256.length !== 32) return fail("skill_attestation_invalid");

    if (item.path === SKILL_MANIFEST_RELATIVE_PATH) hasManifestFile = true;
    foldedPaths.add(folded);
    previousPath = item.path;
    payloadFiles.push(Object.freeze({
      path: item.path,
      size: item.size,
      sha256: item.sha256,
    }));
  }

  if (!hasManifestFile) return fail("skill_attestation_invalid");

  return ok(Object.freeze({
    schemaVersion: 1,
    id: parsedId.id,
    version: value.version,
    bundleFormat: SUPPORTED_SKILL_BUNDLE_FORMAT,
    bundleDigestRef: Object.freeze(bundleDigestRef),
    manifestSha512: value.manifestSha512,
    tagManifestSha512: value.tagManifestSha512,
    payloadFiles: Object.freeze(payloadFiles),
  }));
}

function parseSkillManifest(value, verifiedPayloadPaths) {
  if (validateSkillManifest(value) !== null) return fail("skill_manifest_invalid");
  if (verifiedPayloadPaths) {
    if (!verifiedPayloadPaths.has(SKILL_MANIFEST_RELATIVE_PATH)) return fail("skill_manifest_invalid");
    if (!verifiedPayloadPaths.has(value.instructions)) return fail("skill_manifest_invalid");
    if (Object.hasOwn(value, "regressionFixtures")) {
      for (const fixture of value.regressionFixtures) {
        if (!verifiedPayloadPaths.has(fixture)) return fail("skill_manifest_invalid");
      }
    }
  }
  return ok(Object.freeze({
    schemaVersion: 1,
    id: value.id,
    version: value.version,
    title: value.title,
    description: value.description,
    compatibility: freezeArtifactCompatibility("skill", value.compatibility),
    instructions: value.instructions,
    ...(Object.hasOwn(value, "regressionFixtures") ? { regressionFixtures: Object.freeze([...value.regressionFixtures]) } : {}),
  }));
}

export function evaluateSkillCompatibility(manifest, target) {
  const c = manifest.compatibility;
  if (!target || typeof target !== "object") {
    return { compatible: false, axis: "pcv", code: "skill_incompatible_pcv" };
  }
  if (!parseSemVer(target.pcv) || !satisfiesPcvRange(target.pcv, c.pcvRange)) {
    return { compatible: false, axis: "pcv", code: "skill_incompatible_pcv" };
  }
  if (typeof target.clientHost !== "string" || c.clientHost !== target.clientHost) {
    return { compatible: false, axis: "client_host", code: "skill_incompatible_client_host" };
  }
  if (typeof target.mcpProfile !== "string" || c.mcpProfile !== target.mcpProfile) {
    return { compatible: false, axis: "mcp_profile", code: "skill_incompatible_mcp_profile" };
  }
  for (const req of c.requiredAbilities) {
    if (typeof target.hasAbility !== "function" || !target.hasAbility(req.abilityId, req.schemaVersion)) {
      return { compatible: false, axis: "required_abilities", code: "skill_incompatible_required_abilities" };
    }
  }
  const targetBundleFormat = target.bundleFormat ?? SUPPORTED_SKILL_BUNDLE_FORMAT;
  if (c.bundleFormat !== SUPPORTED_SKILL_BUNDLE_FORMAT || c.bundleFormat !== targetBundleFormat) {
    return { compatible: false, axis: "bundle_format", code: "skill_incompatible_bundle_format" };
  }
  const targetSignatureProfile = target.signatureProfile ?? SIGNATURE_PROFILE_DSSE_ED25519_JCS;
  if (c.signatureProfile !== SIGNATURE_PROFILE_DSSE_ED25519_JCS || c.signatureProfile !== targetSignatureProfile) {
    return { compatible: false, axis: "signature_profile", code: "skill_incompatible_signature_profile" };
  }
  return { compatible: true };
}

function normalizeLimits(candidate) {
  if (candidate === undefined) return ok(DEFAULT_SKILL_BUNDLE_LIMITS);
  const keys = Object.keys(DEFAULT_SKILL_BUNDLE_LIMITS);
  if (!exactRecord(candidate, keys)) {
    return fail("skill_limits_invalid");
  }
  for (const key of keys) {
    const val = candidate[key];
    if (!integerWithin(val, 1, LIMIT_CAPS[key])) {
      return fail("skill_limits_invalid");
    }
  }
  if (candidate.maxTotalBytes < candidate.maxFileBytes) return fail("skill_limits_invalid");
  return ok(Object.freeze({ ...candidate }));
}

function readSortedDirNames(absolute, budget, limits) {
  const dir = opendirSync(absolute);
  const names = [];
  try {
    for (let entry = dir.readSync(); entry !== null; entry = dir.readSync()) {
      budget.entries += 1;
      if (budget.entries > limits.maxEntries) throw new Error("skill_limits_exceeded");
      names.push(entry.name);
    }
  } finally {
    dir.closeSync();
  }
  names.sort(compareCodePoints);
  const folded = new Set();
  for (const name of names) {
    if (name === "." || name === ".." || name.startsWith(".")) {
      throw new Error("skill_path_invalid");
    }
    const key = normalizeCollisionKey(name);
    if (folded.has(key)) throw new Error("skill_case_collision");
    folded.add(key);
  }
  return names;
}

function walkPayloadSubtree(dataRoot, relative, depth, limits, budget, filesOut, dirsOut) {
  if (depth > limits.maxDepth) throw new Error("skill_limits_exceeded");
  const currentDir = relative ? path.join(dataRoot, relative) : dataRoot;
  const names = readSortedDirNames(currentDir, budget, limits);

  for (const name of names) {
    const childRel = relative ? `${relative}/${name}` : name;
    if (!isNormalizedPayloadPath(childRel)) throw new Error("skill_path_invalid");
    if (Buffer.byteLength(`data/${childRel}`) > limits.maxPathBytes) throw new Error("skill_limits_exceeded");
    const abs = path.join(dataRoot, childRel);
    const st = lstatSync(abs);
    if (st.isSymbolicLink() || (!st.isFile() && !st.isDirectory())) {
      throw new Error("skill_entry_type_invalid");
    }
    if (st.isFile()) {
      if (st.nlink !== 1) throw new Error("skill_hardlink_invalid");
      if ((st.mode & 0o022) !== 0) throw new Error("skill_file_mode_invalid");
      if ((st.mode & 0o111) !== 0) throw new Error("skill_executable_bit_forbidden");
      budget.files += 1;
      budget.bytes += st.size;
      if (
        budget.files > limits.maxFiles
        || st.size > limits.maxFileBytes
        || budget.bytes > limits.maxTotalBytes
        || !Number.isSafeInteger(budget.bytes)
      ) {
        throw new Error("skill_limits_exceeded");
      }
      filesOut.set(childRel, fileIdentity(st));
    } else {
      if ((st.mode & 0o022) !== 0) throw new Error("skill_file_mode_invalid");
      dirsOut.add(childRel);
      walkPayloadSubtree(dataRoot, childRel, depth + 1, limits, budget, filesOut, dirsOut);
    }
  }
}

const KNOWN_WALK_ERRORS = new Set([
  "skill_limits_exceeded",
  "skill_path_invalid",
  "skill_case_collision",
  "skill_entry_type_invalid",
  "skill_hardlink_invalid",
  "skill_file_mode_invalid",
  "skill_executable_bit_forbidden",
  "skill_inventory_invalid",
]);

function walkSkillBundle(root, limits) {
  const budget = { entries: 0, files: 0, bytes: 0 };
  const topIdentities = new Map();
  const payloadFiles = new Map();
  const actualDirs = new Set();

  try {
    const topNames = readSortedDirNames(root, budget, limits);
    const expectedTop = [...SKILL_BUNDLE_TOP_LEVEL_FILES, "data"].sort(compareCodePoints);
    if (topNames.length !== expectedTop.length || topNames.some((n, i) => n !== expectedTop[i])) {
      for (const name of topNames) {
        const st = lstatSync(path.join(root, name));
        if (st.isSymbolicLink() || (!st.isFile() && !st.isDirectory())) return fail("skill_entry_type_invalid");
        if (st.isFile()) {
          if (st.nlink !== 1) return fail("skill_hardlink_invalid");
          if ((st.mode & 0o022) !== 0) return fail("skill_file_mode_invalid");
          if ((st.mode & 0o111) !== 0) return fail("skill_executable_bit_forbidden");
        }
      }
      return fail("skill_inventory_invalid");
    }

    for (const name of topNames) {
      const abs = path.join(root, name);
      const st = lstatSync(abs);
      if (st.isSymbolicLink()) return fail("skill_entry_type_invalid");
      if (name === "data") {
        if (!st.isDirectory()) return fail("skill_entry_type_invalid");
        if ((st.mode & 0o022) !== 0) return fail("skill_file_mode_invalid");
        if (realpathSync(abs) !== abs) return fail("skill_entry_type_invalid");
        walkPayloadSubtree(abs, "", 1, limits, budget, payloadFiles, actualDirs);
      } else {
        if (!TOP_LEVEL_FILES_SET.has(name) || !st.isFile()) return fail("skill_entry_type_invalid");
        if (st.nlink !== 1) return fail("skill_hardlink_invalid");
        if ((st.mode & 0o022) !== 0) return fail("skill_file_mode_invalid");
        if ((st.mode & 0o111) !== 0) return fail("skill_executable_bit_forbidden");
        if (st.size > limits.maxManifestBytes) return fail("skill_limits_exceeded");
        topIdentities.set(name, fileIdentity(st));
      }
    }
  } catch (err) {
    if (err instanceof Error && KNOWN_WALK_ERRORS.has(err.message)) {
      return fail(err.message);
    }
    return fail("skill_inventory_invalid");
  }

  const inferredDirs = new Set();
  for (const rel of payloadFiles.keys()) {
    let parent = path.posix.dirname(rel);
    while (parent !== ".") {
      inferredDirs.add(parent);
      parent = path.posix.dirname(parent);
    }
  }
  if (inferredDirs.size !== actualDirs.size || [...actualDirs].some(d => !inferredDirs.has(d))) {
    return fail("skill_inventory_invalid");
  }

  return ok({ topIdentities, payloadFiles });
}

function isSameOrContainedPath(parentCandidate, childCandidate) {
  const rel = path.relative(parentCandidate, childCandidate);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

function safeUnpackPayload(options) {
  const raw = options.unpackDir;
  if (typeof raw !== "string" || raw.length === 0 || !path.isAbsolute(raw) || raw.endsWith("/") || path.normalize(raw) !== raw) {
    return fail("skill_unpack_target_invalid");
  }
  try {
    lstatSync(raw);
    return fail("skill_unpack_target_exists");
  } catch (err) {
    if (err?.code !== "ENOENT") return fail("skill_unpack_target_invalid");
  }

  const parent = path.dirname(raw);
  try {
    const parentStat = lstatSync(parent);
    if (
      !parentStat.isDirectory()
      || parentStat.isSymbolicLink()
      || (parentStat.mode & 0o022) !== 0
      || realpathSync(parent) !== parent
    ) {
      return fail("skill_unpack_target_invalid");
    }
  } catch {
    return fail("skill_unpack_target_invalid");
  }

  if (
    isSameOrContainedPath(options.bundleDir, raw)
    || isSameOrContainedPath(raw, options.bundleDir)
    || isSameOrContainedPath(options.catalogDir, raw)
    || isSameOrContainedPath(raw, options.catalogDir)
  ) {
    return fail("skill_unpack_target_invalid");
  }

  const stagingDir = path.join(parent, `.wpx-skill-unpack-${process.pid}-${Date.now()}-${randomBytes(8).toString("hex")}`);
  try {
    mkdirSync(stagingDir, { mode: 0o700 });
    const sortedRelPaths = [...options.verifiedPayloadBytes.keys()].sort(compareCodePoints);
    for (const rel of sortedRelPaths) {
      const targetFile = path.join(stagingDir, rel);
      const targetDir = path.dirname(targetFile);
      if (targetDir !== stagingDir) {
        mkdirSync(targetDir, { recursive: true, mode: 0o700 });
      }
      const fd = openSync(targetFile, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | NOFOLLOW, 0o600);
      try {
        const buf = options.verifiedPayloadBytes.get(rel);
        let written = 0;
        while (written < buf.length) {
          written += writeSync(fd, buf, written, buf.length - written);
        }
      } finally {
        closeSync(fd);
      }
    }
    renameSync(stagingDir, raw);
    return ok(raw);
  } catch {
    try { rmSync(stagingDir, { recursive: true, force: true }); } catch { /* ignore cleanup error */ }
    return fail("skill_unpack_target_invalid");
  }
}

/**
 * Verifies an immutable `wpx.skill-bundle.v1` directory offline against a
 * verified `ADR-0054` signed catalog, active non-revoked signing keys, BagIt
 * 1.0 SHA-512 manifests, filesystem custody invariants, and all 5 `FR-SKILL-003`
 * compatibility axes without holding any CMS credential or touching the network.
 */
export function verifySkillBundleDirectory(options) {
  const limitsRes = normalizeLimits(options?.limits);
  if (!limitsRes.ok) return limitsRes;
  const limits = limitsRes.value;

  const catalogRes = readSignedCatalogDirectory({
    root: options?.catalogDir,
    anchor: options?.anchor,
    maxEnvelopeBytes: options?.maxCatalogEnvelopeBytes,
  });
  if (!catalogRes.ok) return catalogRes;
  const catalog = catalogRes.value;

  const parsedTargetId = parseArtifactId(options.skillId);
  if (!parsedTargetId || !parseSemVer(options.skillVersion)) {
    return fail("skill_not_in_catalog");
  }
  const catalogArtifact = catalog.index.artifacts.find(
    a => a.kind === "skill" && a.id === parsedTargetId.id && a.version === options.skillVersion,
  );
  if (!catalogArtifact || catalogArtifact.kind !== "skill") {
    return fail("skill_not_in_catalog");
  }

  const advisoryEval = evaluateArtifactAdvisoryStatus(catalog, {
    kind: "skill",
    id: catalogArtifact.id,
    version: catalogArtifact.version,
    digestRef: catalogArtifact.digestRef,
  });
  if (advisoryEval.status === "revoked") {
    return fail("skill_revoked");
  }
  if (advisoryEval.status === "advisory_warning" && options.allowAdvisoryWarnings !== true) {
    return fail("skill_advisory_blocked");
  }

  if (typeof options.bundleDir !== "string" || options.bundleDir.length === 0) {
    return fail("skill_root_invalid");
  }
  const resolvedBundleDir = path.resolve(options.bundleDir);
  let rootStat;
  try {
    rootStat = lstatSync(resolvedBundleDir);
  } catch (err) {
    return fail(err?.code === "ENOENT" ? "skill_root_missing" : "skill_root_invalid");
  }
  try {
    if (
      !rootStat.isDirectory()
      || rootStat.isSymbolicLink()
      || (rootStat.mode & 0o022) !== 0
      || realpathSync(resolvedBundleDir) !== resolvedBundleDir
    ) {
      return fail("skill_root_invalid");
    }
  } catch {
    return fail("skill_root_invalid");
  }

  const walkedRes = walkSkillBundle(resolvedBundleDir, limits);
  if (!walkedRes.ok) return walkedRes;
  const walked = walkedRes.value;

  const bagitRes = readRegularNonExecFile(path.join(resolvedBundleDir, "bagit.txt"), limits.maxManifestBytes, walked.topIdentities.get("bagit.txt"));
  if (!bagitRes.ok) return bagitRes;
  try {
    if (utf8Fatal.decode(bagitRes.value) !== SKILL_BAGIT_TXT) return fail("skill_bagit_invalid");
  } catch {
    return fail("skill_bagit_invalid");
  }

  const bagManifestRes = readRegularNonExecFile(path.join(resolvedBundleDir, "manifest-sha512.txt"), limits.maxManifestBytes, walked.topIdentities.get("manifest-sha512.txt"));
  if (!bagManifestRes.ok) return bagManifestRes;

  const tagManifestRes = readRegularNonExecFile(path.join(resolvedBundleDir, "tagmanifest-sha512.txt"), limits.maxManifestBytes, walked.topIdentities.get("tagmanifest-sha512.txt"));
  if (!tagManifestRes.ok) return tagManifestRes;

  let tagText;
  try {
    tagText = utf8Fatal.decode(tagManifestRes.value);
  } catch {
    return fail("skill_bagit_manifest_invalid");
  }
  const tagMapRes = parseSkillSha512Manifest(tagText);
  if (!tagMapRes.ok) return tagMapRes;
  const tagMap = tagMapRes.value;
  if (tagMap.size !== 2 || tagMap.get("bagit.txt") !== sha512Hex(bagitRes.value) || tagMap.get("manifest-sha512.txt") !== sha512Hex(bagManifestRes.value)) {
    return fail("skill_tagmanifest_mismatch");
  }

  const actualTagManifestSha512 = sha512Hex(tagManifestRes.value);
  const actualManifestSha512 = sha512Hex(bagManifestRes.value);
  const actualBundleDigestRef = Object.freeze({
    profile: ARTIFACT_DIGEST_PROFILES.skill,
    algorithm: "sha-256",
    digest: sha256Base64Url(tagManifestRes.value),
  });

  let manifestText;
  try {
    manifestText = utf8Fatal.decode(bagManifestRes.value);
  } catch {
    return fail("skill_bagit_manifest_invalid");
  }
  const payloadMapRes = parseSkillSha512Manifest(manifestText);
  if (!payloadMapRes.ok) return payloadMapRes;
  const payloadMap = payloadMapRes.value;
  if (payloadMap.size !== walked.payloadFiles.size) return fail("skill_inventory_invalid");

  const verifiedPayloadBytes = new Map();
  const actualAttestedFiles = [];
  for (const [bagPath, expectedSha512] of payloadMap.entries()) {
    if (!bagPath.startsWith("data/")) return fail("skill_bagit_manifest_invalid");
    const rel = bagPath.slice("data/".length);
    if (!isNormalizedPayloadPath(rel)) return fail("skill_path_invalid");
    const id = walked.payloadFiles.get(rel);
    if (!id) return fail("skill_inventory_invalid");
    const bytesRes = readRegularNonExecFile(path.join(resolvedBundleDir, "data", rel), limits.maxFileBytes, id);
    if (!bytesRes.ok) return bytesRes;
    if (sha512Hex(bytesRes.value) !== expectedSha512) {
      return fail("skill_payload_digest_mismatch");
    }
    verifiedPayloadBytes.set(rel, bytesRes.value);
    actualAttestedFiles.push({
      path: rel,
      size: bytesRes.value.length,
      sha256: sha256Base64Url(bytesRes.value),
    });
  }
  if (!verifiedPayloadBytes.has(SKILL_MANIFEST_RELATIVE_PATH)) {
    return fail("skill_manifest_invalid");
  }

  const dsseBytesRes = readRegularNonExecFile(path.join(resolvedBundleDir, "bundle.dsse.json"), limits.maxManifestBytes, walked.topIdentities.get("bundle.dsse.json"));
  if (!dsseBytesRes.ok) return dsseBytesRes;
  let dsseJson;
  try {
    dsseJson = JSON.parse(utf8Fatal.decode(dsseBytesRes.value));
  } catch {
    return fail("skill_attestation_invalid");
  }
  const publicationSigningKeysRes = selectCatalogSigningKeysAtPublication(
    catalog,
    catalogArtifact.publishedAt,
    options.anchor.maxClockSkewSeconds,
  );
  if (!publicationSigningKeysRes.ok) return publicationSigningKeysRes;
  const dsseVerified = verifyDsseEnvelopeDetailed(
    dsseJson,
    DSSE_PAYLOAD_TYPE_SKILL_BUNDLE,
    publicationSigningKeysRes.value,
    catalog.trustRoot.catalogSigningThreshold,
  );
  if (!dsseVerified.ok) {
    return fail(dsseVerified.code === "dsse_signature_invalid" || dsseVerified.code === "dsse_trust_configuration_invalid"
      ? "skill_signature_invalid"
      : "skill_attestation_invalid");
  }

  const attestationRes = parseSkillBundleAttestation(dsseVerified.value.payload);
  if (!attestationRes.ok) return attestationRes;
  const attestation = attestationRes.value;

  if (attestation.id !== catalogArtifact.id || attestation.version !== catalogArtifact.version) {
    return fail("skill_identity_mismatch");
  }
  if (
    attestation.bundleDigestRef.digest !== actualBundleDigestRef.digest
    || actualBundleDigestRef.digest !== catalogArtifact.digestRef.digest
  ) {
    return fail("skill_digest_mismatch");
  }
  if (
    attestation.manifestSha512 !== actualManifestSha512
    || attestation.tagManifestSha512 !== actualTagManifestSha512
    || attestation.payloadFiles.length !== actualAttestedFiles.length
  ) {
    return fail("skill_attestation_mismatch");
  }
  actualAttestedFiles.sort((left, right) => compareCodePoints(left.path, right.path));
  for (let i = 0; i < actualAttestedFiles.length; i += 1) {
    const a = attestation.payloadFiles[i];
    const b = actualAttestedFiles[i];
    if (a.path !== b.path || a.size !== b.size || a.sha256 !== b.sha256) {
      return fail("skill_attestation_mismatch");
    }
  }

  let manifestJson;
  try {
    manifestJson = JSON.parse(utf8Fatal.decode(verifiedPayloadBytes.get(SKILL_MANIFEST_RELATIVE_PATH)));
  } catch {
    return fail("skill_manifest_invalid");
  }
  const manifestRes = parseSkillManifest(manifestJson, new Set(verifiedPayloadBytes.keys()));
  if (!manifestRes.ok) return manifestRes;
  const manifest = manifestRes.value;

  if (manifest.id !== catalogArtifact.id || manifest.version !== catalogArtifact.version) {
    return fail("skill_identity_mismatch");
  }
  if (canonicalJson(manifest.compatibility) !== canonicalJson(catalogArtifact.compatibility)) {
    return fail("skill_catalog_compatibility_mismatch");
  }

  const compatResult = evaluateSkillCompatibility(manifest, options.target);
  if (!compatResult.compatible) {
    return fail(compatResult.code);
  }

  let unpackedTo;
  if (options.unpackDir !== undefined) {
    const unpackRes = safeUnpackPayload({
      unpackDir: options.unpackDir,
      bundleDir: resolvedBundleDir,
      catalogDir: path.resolve(options.catalogDir),
      verifiedPayloadBytes,
    });
    if (!unpackRes.ok) return unpackRes;
    unpackedTo = unpackRes.value;
  }

  const summaries = advisoryEval.warnings.map(adv => Object.freeze({
    advisoryId: adv.advisoryId,
    severity: adv.severity,
    action: adv.action,
    issuedAt: adv.issuedAt,
    reason: adv.reason,
  }));

  return ok(Object.freeze({
    id: manifest.id,
    version: manifest.version,
    digestRef: actualBundleDigestRef,
    manifest,
    instructionsPath: manifest.instructions,
    verifiedFilesCount: verifiedPayloadBytes.size,
    advisoryStatus: advisoryEval.status,
    advisories: Object.freeze(summaries),
    ...(unpackedTo !== undefined ? { unpackedTo } : {}),
  }));
}
