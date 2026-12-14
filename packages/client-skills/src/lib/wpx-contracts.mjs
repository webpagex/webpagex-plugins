// Standalone published-contract helpers for WebpageX ecosystem periphery
// tooling (ADR-0054, ADR-0055, ADR-0059 D1). This module re-implements only
// the PUBLIC wire contracts (RFC 8785 JCS, DSSEv1 PAE, the
// `wpx.dsse-ed25519-jcs.v1` envelope, BagIt 1.0 SHA-512 manifests, and the
// closed catalog / Skill record shapes) on Node built-ins. It imports nothing
// from apps/webpagex or apps/control-plane and adds no npm dependency, so the
// periphery CLIs that use it can be lifted into an external OSS repository
// unchanged.

import { createHash, createPrivateKey, createPublicKey, sign as cryptoSign, verify as cryptoVerify } from "node:crypto";
import {
  closeSync,
  constants,
  fstatSync,
  fsyncSync,
  lstatSync,
  openSync,
  readSync,
  statSync,
  realpathSync,
  writeSync,
} from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

export const CURRENT_PCV = "1.0.0";
export const SUPPORTED_MCP_PROFILE = "2026-07-28";
export const SUPPORTED_BLOCK_FORMAT = "webpagex.blocks.v1";
export const SUPPORTED_SKILL_BUNDLE_FORMAT = "wpx.skill-bundle.v1";
export const SIGNATURE_PROFILE_DSSE_ED25519_JCS = "wpx.dsse-ed25519-jcs.v1";

export const DSSE_PAYLOAD_TYPE_CATALOG_TRUST_ROOT = "application/vnd.webpagex.catalog-trust-root.v1+json";
export const DSSE_PAYLOAD_TYPE_CATALOG_SNAPSHOT = "application/vnd.webpagex.catalog-snapshot.v1+json";
export const DSSE_PAYLOAD_TYPE_CATALOG_INDEX = "application/vnd.webpagex.catalog-index.v1+json";
export const DSSE_PAYLOAD_TYPE_CATALOG_ADVISORIES = "application/vnd.webpagex.catalog-advisories.v1+json";
export const DSSE_PAYLOAD_TYPE_SKILL_BUNDLE = "application/vnd.webpagex.skill-bundle.v1+json";

export const ARTIFACT_DIGEST_PROFILES = Object.freeze({
  plugin: "wpx.plugin-release.v1",
  theme: "wpx.theme-release.v2",
  skill: "wpx.skill-bundle.v1",
});
export const CATALOG_METADATA_DIGEST_PROFILES = Object.freeze({
  index: "wpx.catalog-index.v1",
  advisories: "wpx.catalog-advisories.v1",
});

export const TRUST_ROOT_FILE = "trust-root.dsse.json";
export const SNAPSHOT_FILE = "snapshot.dsse.json";
export const INDEX_FILE = "index.dsse.json";
export const ADVISORIES_FILE = "advisories.dsse.json";
export const CATALOG_FILES = Object.freeze([ADVISORIES_FILE, INDEX_FILE, SNAPSHOT_FILE, TRUST_ROOT_FILE]);

export const SKILL_BAGIT_TXT = "BagIt-Version: 1.0\nTag-File-Character-Encoding: UTF-8\n";
export const SKILL_MANIFEST_RELATIVE_PATH = "skill.json";

/** The verifier's default custody limits; a packed bundle must fit them to verify. */
export const SKILL_BUNDLE_LIMITS = Object.freeze({
  maxFiles: 256,
  maxEntries: 512,
  maxFileBytes: 2 * 1024 * 1024,
  maxTotalBytes: 16 * 1024 * 1024,
  maxDepth: 8,
  maxPathBytes: 255,
});

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const KEY_ID_PATTERN = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const ARTIFACT_ID_PATTERN = /^([a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?)\/([a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?)$/;
const SEMVER_PATTERN = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/;
const COMPARATOR_PATTERN = /^(>=|<=|>|<|=)(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/;
const INSTANT_PATTERN = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/;
const MCP_DATE_PATTERN = /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/;
const ABILITY_ID_PATTERN = /^[a-z0-9]+(?:-[a-z0-9]+)*\/[a-z0-9]+(?:-[a-z0-9]+)*$/;
const ADVISORY_ID_PATTERN = /^WPX-ADV-[0-9]{4}-[0-9]{4,}$/;
const RELATIVE_PAYLOAD_PATH_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]*(?:\/[A-Za-z0-9][A-Za-z0-9._-]*)*$/;
const PAYLOAD_TYPE_PATTERN = /^application\/vnd\.webpagex\.[a-z0-9-]+(?:\.[a-z0-9-]+)*\.v[1-9][0-9]*\+json$/;
const DIGEST43_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const SIG_BASE64URL_PATTERN = /^[A-Za-z0-9_-]{86}$/;
const MAX_DSSE_SIGNATURES = 8;
const MAX_DSSE_PAYLOAD_BASE64URL_CHARS = 16_777_216;
const SAFE_HTTP_URI_PATTERN = /^(?=[\x21-\x7e]+$)(?!http:\/\/[^/?#]*:80\/)(?!https:\/\/[^/?#]*:443\/)(?!https?:\/\/[^/?#]*@)(?!https?:\/\/[^/?#]*:0[0-9]+\/)https?:\/\/(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?::[1-9][0-9]{0,4})?\/[^\s?#]*(?:\?[^\s#]+)?$/;
const MAX_SEMVER_COMPONENT = 999_999_999;
const NOFOLLOW = constants.O_NOFOLLOW ?? 0;
const utf8Fatal = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** A typed, closed refusal: the CLIs print `code` and never a stack or a value. */
export class ContractError extends Error {
  constructor(code, detail) {
    super(code);
    this.code = code;
    if (detail !== undefined) this.detail = detail;
  }
}

export function refuse(code, detail) {
  throw new ContractError(code, detail);
}

// ---------------------------------------------------------------------------
// RFC 8785 JSON Canonicalization Scheme (I-JSON subset, fail closed)
// ---------------------------------------------------------------------------

function assertNoLoneSurrogate(value) {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        i += 1;
        continue;
      }
      throw new TypeError("canonical_json_lone_surrogate");
    }
    if (code >= 0xdc00 && code <= 0xdfff) throw new TypeError("canonical_json_lone_surrogate");
  }
  return value;
}

/**
 * RFC 8785 canonical JSON. Keys sort by UTF-16 code units (JavaScript's
 * default sort), numbers use ECMAScript shortest round-trip form, and every
 * non-JSON value (undefined, non-finite numbers, sparse arrays, non-plain
 * objects, cycles) throws.
 */
export function canonicalJson(value) {
  const active = new Set();
  const encode = current => {
    if (current === null) return "null";
    const kind = typeof current;
    if (kind === "boolean") return current ? "true" : "false";
    if (kind === "number") {
      if (!Number.isFinite(current)) throw new TypeError("canonical_json_non_finite");
      return Object.is(current, -0) ? "0" : JSON.stringify(current);
    }
    if (kind === "string") return JSON.stringify(assertNoLoneSurrogate(current));
    if (kind !== "object") throw new TypeError("canonical_json_unsupported_type");
    if (typeof current.toJSON === "function") throw new TypeError("canonical_json_to_json");
    if (active.has(current)) throw new TypeError("canonical_json_cycle");
    active.add(current);
    try {
      if (Array.isArray(current)) {
        const parts = [];
        for (let index = 0; index < current.length; index += 1) {
          if (!Object.prototype.hasOwnProperty.call(current, index)) throw new TypeError("canonical_json_sparse_array");
          parts.push(encode(current[index]));
        }
        return `[${parts.join(",")}]`;
      }
      const proto = Object.getPrototypeOf(current);
      if (proto !== Object.prototype && proto !== null) throw new TypeError("canonical_json_non_plain_object");
      const keys = Object.keys(current).sort();
      const parts = [];
      for (const key of keys) {
        const entry = current[key];
        if (entry === undefined) throw new TypeError("canonical_json_undefined");
        parts.push(`${JSON.stringify(assertNoLoneSurrogate(key))}:${encode(entry)}`);
      }
      return `{${parts.join(",")}}`;
    } finally {
      active.delete(current);
    }
  };
  return encode(value);
}

// ---------------------------------------------------------------------------
// Encodings and digests
// ---------------------------------------------------------------------------

export function toBase64Url(bytes) {
  return Buffer.from(bytes).toString("base64url");
}

/** Strict canonical unpadded base64url decode; `null` on any non-canonical input. */
export function fromBase64Url(value) {
  if (typeof value !== "string" || /[^A-Za-z0-9_-]/.test(value) || value.length % 4 === 1) return null;
  const bytes = Buffer.from(value, "base64url");
  return bytes.toString("base64url") === value ? bytes : null;
}

export function sha512Hex(bytes) {
  return createHash("sha512").update(bytes).digest("hex");
}

export function sha256Base64Url(bytes) {
  return createHash("sha256").update(bytes).digest("base64url");
}

/** Unicode code-point order used by every BagIt manifest and attestation list. */
export function compareCodePoints(left, right) {
  const rank = unit => (unit >= 0xe000 ? unit - 0x800 : unit >= 0xd800 ? unit + 0x2000 : unit);
  const length = Math.min(left.length, right.length);
  for (let index = 0; index < length; index += 1) {
    const a = left.charCodeAt(index);
    const b = right.charCodeAt(index);
    if (a !== b) return rank(a) - rank(b);
  }
  return left.length - right.length;
}

export function normalizeCollisionKey(nameOrPath) {
  return nameOrPath.normalize("NFC").toLocaleLowerCase("en-US");
}

export function encodeSha512Manifest(checksums) {
  return [...checksums.keys()]
    .sort(compareCodePoints)
    .map(file => `${checksums.get(file)}  ${file}\n`)
    .join("");
}

// ---------------------------------------------------------------------------
// Closed value predicates (mirroring the published JSON contracts)
// ---------------------------------------------------------------------------

export function textWithin(value, min, max) {
  return typeof value === "string" && value.length >= min && value.length <= max;
}

export function integerWithin(value, min, max) {
  return Number.isSafeInteger(value) && value >= min && value <= max;
}

export function isPlainRecord(value) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

export function exactRecord(value, keys) {
  if (!isPlainRecord(value)) return false;
  const actual = Object.keys(value).sort();
  const expected = [...keys].sort();
  return actual.length === expected.length && actual.every((key, index) => key === expected[index]);
}

/** Keys drawn from `required ∪ optional`, with every required key present. */
export function closedRecord(value, required, optional = []) {
  if (!isPlainRecord(value)) return false;
  const allowed = new Set([...required, ...optional]);
  return Object.keys(value).every(key => allowed.has(key)) && required.every(key => Object.hasOwn(value, key));
}

export function isValidKeyId(value) {
  return textWithin(value, 1, 64) && KEY_ID_PATTERN.test(value);
}

export function canonicalInstant(value) {
  if (typeof value !== "string" || !INSTANT_PATTERN.test(value)) return false;
  const millis = Date.parse(value);
  return Number.isFinite(millis) && new Date(millis).toISOString().replace(/\.\d{3}Z$/, "Z") === value;
}

export function nowInstant(millis = Date.now()) {
  return new Date(millis).toISOString().replace(/\.\d{3}Z$/, "Z");
}

/** Adds an integer number of seconds to a canonical UTC instant (`YYYY-MM-DDTHH:MM:SSZ`). */
export function addSeconds(instant, deltaSeconds) {
  if (!canonicalInstant(instant) || !Number.isSafeInteger(deltaSeconds)) {
    throw new RangeError("canonical_instant_out_of_range");
  }
  const ms = Date.parse(instant) + deltaSeconds * 1000;
  if (!Number.isFinite(ms)) throw new RangeError("canonical_instant_out_of_range");
  const formatted = new Date(ms).toISOString();
  if (!/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.\d{3}Z$/.test(formatted)) {
    throw new RangeError("canonical_instant_out_of_range");
  }
  return formatted.replace(/\.\d{3}Z$/, "Z");
}

export function parseArtifactId(value) {
  if (!textWithin(value, 3, 105)) return null;
  const match = ARTIFACT_ID_PATTERN.exec(value);
  return match ? { namespace: match[1], slug: match[2], id: value } : null;
}

export function parseSemVer(value) {
  if (!textWithin(value, 5, 32)) return null;
  const match = SEMVER_PATTERN.exec(value);
  if (!match) return null;
  const parts = [Number(match[1]), Number(match[2]), Number(match[3])];
  if (parts.some(part => !integerWithin(part, 0, MAX_SEMVER_COMPONENT))) return null;
  return { major: parts[0], minor: parts[1], patch: parts[2] };
}

export function compareSemVer(left, right) {
  if (left.major !== right.major) return left.major < right.major ? -1 : 1;
  if (left.minor !== right.minor) return left.minor < right.minor ? -1 : 1;
  if (left.patch !== right.patch) return left.patch < right.patch ? -1 : 1;
  return 0;
}

function semver(major, minor, patch) {
  return [major, minor, patch].every(part => integerWithin(part, 0, MAX_SEMVER_COMPONENT)) ? { major, minor, patch } : null;
}

function tighter(current, next, wantMax) {
  if (current === null) return next;
  const cmp = compareSemVer(current.version, next.version);
  if (cmp === 0) return { version: current.version, inclusive: current.inclusive && next.inclusive };
  return (wantMax ? cmp > 0 : cmp < 0) ? next : current;
}

/** The explicit SemVer range grammar of ADR-0054 (`M.m.p`, `^`, `~`, or 1..4 comparators). */
export function parseSemverRange(value, { requireUpperBound = false } = {}) {
  if (!textWithin(value, 1, 64)) return null;
  if (value !== value.trim() || value.includes("||") || /[\t\r\n]/.test(value) || value.includes("  ")) return null;
  let min = null;
  let max = null;
  if (value.startsWith("^") || value.startsWith("~")) {
    const base = parseSemVer(value.slice(1));
    if (!base) return null;
    const upper = value.startsWith("~")
      ? semver(base.major, base.minor + 1, 0)
      : base.major > 0 ? semver(base.major + 1, 0, 0)
        : base.minor > 0 ? semver(0, base.minor + 1, 0) : semver(0, 0, base.patch + 1);
    if (!upper) return null;
    min = { version: base, inclusive: true };
    max = { version: upper, inclusive: false };
  } else if (SEMVER_PATTERN.test(value)) {
    const exact = parseSemVer(value);
    if (!exact) return null;
    min = { version: exact, inclusive: true };
    max = { version: exact, inclusive: true };
  } else {
    const tokens = value.split(" ");
    if (tokens.length < 1 || tokens.length > 4) return null;
    for (const token of tokens) {
      const match = COMPARATOR_PATTERN.exec(token);
      if (!match) return null;
      const version = semver(Number(match[2]), Number(match[3]), Number(match[4]));
      if (!version) return null;
      const op = match[1];
      if (op === "=" || op === ">=" || op === ">") min = tighter(min, { version, inclusive: op !== ">" }, false);
      if (op === "=" || op === "<=" || op === "<") max = tighter(max, { version, inclusive: op !== "<" }, true);
    }
  }
  if (min === null && max === null) return null;
  if (min !== null && max !== null) {
    const cmp = compareSemVer(min.version, max.version);
    if (cmp > 0 || (cmp === 0 && (!min.inclusive || !max.inclusive))) return null;
  }
  if (requireUpperBound && max === null) return null;
  return { min, max };
}

export function satisfiesSemverRange(version, range) {
  const parsed = parseSemVer(version);
  const compiled = typeof range === "string" ? parseSemverRange(range) : range;
  if (!parsed || !compiled) return false;
  if (compiled.min !== null) {
    const cmp = compareSemVer(parsed, compiled.min.version);
    if (cmp < 0 || (cmp === 0 && !compiled.min.inclusive)) return false;
  }
  if (compiled.max !== null) {
    const cmp = compareSemVer(parsed, compiled.max.version);
    if (cmp > 0 || (cmp === 0 && !compiled.max.inclusive)) return false;
  }
  return true;
}

/** A PCV range needs an explicit upper bound (no unbounded forward claims). */
export function satisfiesPcvRange(pcv, range) {
  const compiled = parseSemverRange(range, { requireUpperBound: true });
  return compiled !== null && satisfiesSemverRange(pcv, compiled);
}

export function isNormalizedPayloadPath(value) {
  if (!textWithin(value, 1, 255) || !RELATIVE_PAYLOAD_PATH_PATTERN.test(value)) return false;
  return value.split("/").every(segment => segment !== "." && segment !== ".." && !segment.startsWith("."));
}

export function isSafeHttpUri(value) {
  return textWithin(value, 8, 2048) && SAFE_HTTP_URI_PATTERN.test(value);
}

export function parseDigestRef(value, expectedProfile) {
  if (!exactRecord(value, ["profile", "algorithm", "digest"])) return null;
  if (value.profile !== expectedProfile || value.algorithm !== "sha-256" || !DIGEST43_PATTERN.test(value.digest ?? "")) return null;
  const decoded = fromBase64Url(value.digest);
  return decoded && decoded.length === 32 ? { profile: expectedProfile, algorithm: "sha-256", digest: value.digest } : null;
}

// ---------------------------------------------------------------------------
// Ed25519 keys and DSSE envelopes
// ---------------------------------------------------------------------------

/** Raw 32-byte Ed25519 public key as canonical base64url (the catalog key form). */
export function rawEd25519PublicKeyBase64Url(keyObject) {
  const publicKey = keyObject.type === "private" ? createPublicKey(keyObject) : keyObject;
  if (publicKey.asymmetricKeyType !== "ed25519") refuse("signing_key_not_ed25519");
  const spki = publicKey.export({ format: "der", type: "spki" });
  if (spki.length !== ED25519_SPKI_PREFIX.length + 32 || !spki.subarray(0, ED25519_SPKI_PREFIX.length).equals(ED25519_SPKI_PREFIX)) {
    refuse("signing_key_not_ed25519");
  }
  return toBase64Url(spki.subarray(ED25519_SPKI_PREFIX.length));
}

export function ed25519PublicKeyFromRaw(publicKeyBase64Url) {
  const raw = fromBase64Url(publicKeyBase64Url);
  if (!raw || raw.length !== 32) return null;
  try {
    return createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, raw]), format: "der", type: "spki" });
  } catch {
    return null;
  }
}

/** DSSEv1 Pre-Authentication Encoding. */
export function dssePae(payloadType, payloadBytes) {
  const typeBytes = Buffer.from(payloadType, "utf8");
  return Buffer.concat([
    Buffer.from(`DSSEv1 ${typeBytes.length} ${payloadType} ${payloadBytes.length} `, "utf8"),
    Buffer.from(payloadBytes),
  ]);
}

/** Signs a JCS payload into a closed `wpx.dsse-ed25519-jcs.v1` envelope (1..8 distinct signers). */
export function signDsseEnvelope({ payloadType, payload, signers }) {
  if (!Array.isArray(signers) || signers.length < 1 || signers.length > 8) refuse("dsse_signers_invalid");
  const payloadBytes = Buffer.from(canonicalJson(payload), "utf8");
  const pae = dssePae(payloadType, payloadBytes);
  const seen = new Set();
  const signatures = signers.map(signer => {
    if (!isValidKeyId(signer.keyId) || seen.has(signer.keyId)) refuse("dsse_signer_keyid_invalid");
    if (signer.privateKey?.asymmetricKeyType !== "ed25519") refuse("signing_key_not_ed25519");
    seen.add(signer.keyId);
    return { keyid: signer.keyId, sig: toBase64Url(cryptoSign(null, pae, signer.privateKey)) };
  });
  return {
    profile: SIGNATURE_PROFILE_DSSE_ED25519_JCS,
    payloadType,
    payload: toBase64Url(payloadBytes),
    signatures,
  };
}

/**
 * Verifies an envelope against `trustedKeys` (`{ keyId, publicKeyBase64Url }`)
 * returning a typed result (`{ ok: true, value }` or `{ ok: false, code }`)
 * matching `domain/ecosystem/dsse.ts`.
 */
export function verifyDsseEnvelopeDetailed(envelope, expectedPayloadType, trustedKeys, threshold) {
  // Same envelope grammar and trust-configuration rules as the core reader
  // (the core domain dsse module): a malformed envelope or an
  // unusable trust configuration is refused outright, never treated as zero
  // signatures against a zero threshold.
  if (!exactRecord(envelope, ["profile", "payloadType", "payload", "signatures"])) {
    return { ok: false, code: "dsse_envelope_invalid" };
  }
  if (envelope.profile !== SIGNATURE_PROFILE_DSSE_ED25519_JCS) {
    return { ok: false, code: "dsse_envelope_invalid" };
  }
  if (!textWithin(envelope.payloadType, 1, 128) || !PAYLOAD_TYPE_PATTERN.test(envelope.payloadType)) {
    return { ok: false, code: "dsse_envelope_invalid" };
  }
  if (!textWithin(envelope.payload, 2, MAX_DSSE_PAYLOAD_BASE64URL_CHARS)) {
    return { ok: false, code: "dsse_envelope_invalid" };
  }
  const payloadBytes = fromBase64Url(envelope.payload);
  if (!payloadBytes || payloadBytes.length < 2) {
    return { ok: false, code: "dsse_envelope_invalid" };
  }
  if (!Array.isArray(envelope.signatures) || envelope.signatures.length < 1 || envelope.signatures.length > MAX_DSSE_SIGNATURES) {
    return { ok: false, code: "dsse_envelope_invalid" };
  }
  const seenKeyIds = new Set();
  for (const entry of envelope.signatures) {
    if (!exactRecord(entry, ["keyid", "sig"]) || !isValidKeyId(entry.keyid) || seenKeyIds.has(entry.keyid)) {
      return { ok: false, code: "dsse_envelope_invalid" };
    }
    if (!textWithin(entry.sig, 86, 86) || !SIG_BASE64URL_PATTERN.test(entry.sig)) {
      return { ok: false, code: "dsse_envelope_invalid" };
    }
    const sig = fromBase64Url(entry.sig);
    if (!sig || sig.length !== 64) {
      return { ok: false, code: "dsse_envelope_invalid" };
    }
    seenKeyIds.add(entry.keyid);
  }
  if (envelope.payloadType !== expectedPayloadType) {
    return { ok: false, code: "dsse_payload_type_mismatch" };
  }
  if (!integerWithin(threshold, 1, MAX_DSSE_SIGNATURES) || !Array.isArray(trustedKeys) || trustedKeys.length < threshold) {
    return { ok: false, code: "dsse_trust_configuration_invalid" };
  }
  const keys = new Map();
  const seenPublicKeys = new Set();
  for (const key of trustedKeys) {
    if (
      key === null
      || typeof key !== "object"
      || Array.isArray(key)
      || !isValidKeyId(key.keyId)
      || typeof key.publicKeyBase64Url !== "string"
      || !DIGEST43_PATTERN.test(key.publicKeyBase64Url)
      || keys.has(key.keyId)
      || seenPublicKeys.has(key.publicKeyBase64Url)
    ) {
      return { ok: false, code: "dsse_trust_configuration_invalid" };
    }
    const publicKey = ed25519PublicKeyFromRaw(key.publicKeyBase64Url);
    if (!publicKey) {
      return { ok: false, code: "dsse_trust_configuration_invalid" };
    }
    keys.set(key.keyId, publicKey);
    seenPublicKeys.add(key.publicKeyBase64Url);
  }
  const pae = dssePae(envelope.payloadType, payloadBytes);
  const verifiedKeyIds = [];
  for (const entry of envelope.signatures) {
    const publicKey = keys.get(entry.keyid);
    if (!publicKey) continue;
    let valid = false;
    try {
      valid = cryptoVerify(null, pae, publicKey, fromBase64Url(entry.sig)) === true;
    } catch {
      valid = false;
    }
    if (valid) verifiedKeyIds.push(entry.keyid);
  }
  if (verifiedKeyIds.length < threshold) {
    return { ok: false, code: "dsse_signature_invalid" };
  }
  let payloadUtf8;
  try {
    payloadUtf8 = utf8Fatal.decode(payloadBytes);
  } catch {
    return { ok: false, code: "dsse_payload_json_invalid" };
  }
  let payload;
  try {
    payload = JSON.parse(payloadUtf8);
  } catch {
    return { ok: false, code: "dsse_payload_json_invalid" };
  }
  try {
    if (canonicalJson(payload) !== payloadUtf8) {
      return { ok: false, code: "dsse_payload_not_canonical_jcs" };
    }
  } catch {
    return { ok: false, code: "dsse_payload_not_canonical_jcs" };
  }
  return {
    ok: true,
    value: Object.freeze({
      payload,
      payloadBytes,
      verifiedKeyIds: Object.freeze(verifiedKeyIds),
    }),
  };
}

/**
 * Verifies an envelope against `trustedKeys` (`{ keyId, publicKeyBase64Url }`)
 * and returns the decoded canonical payload, or `null`.
 */
export function verifyDsseEnvelope(envelope, expectedPayloadType, trustedKeys, threshold) {
  const res = verifyDsseEnvelopeDetailed(envelope, expectedPayloadType, trustedKeys, threshold);
  return res.ok ? { payload: res.value.payload, payloadBytes: res.value.payloadBytes } : null;
}

// ---------------------------------------------------------------------------
// Bounded custody file IO (owner-held inputs, exclusive outputs)
// ---------------------------------------------------------------------------

/**
 * Reads a regular, non-symlinked, single-link file through O_NOFOLLOW and
 * refuses identity drift. `ownerOnly` additionally refuses any group/world
 * permission bit (private keys, credential files).
 */
/**
 * Reads a regular, non-symlinked file with a size cap. By default the file
 * must not be group- or world-writable and must have one link (custody input
 * such as keys and signed metadata); `ownerOnly` also forbids group/world
 * read; `plainInput` relaxes to "not world-writable" for ordinary content.
 */
export function readCustodyFile(filePath, { maxBytes, ownerOnly = false, plainInput = false, refusal = "input_file_invalid" }) {
  const absolute = path.resolve(filePath);
  if (!plainInput) assertCustodyParentDirectory(path.dirname(absolute), refusal);
  let before;
  try {
    before = lstatSync(absolute);
  } catch {
    refuse(refusal);
  }
  if (
    !before.isFile()
    || before.isSymbolicLink()
    || (!plainInput && before.nlink !== 1)
    || (before.mode & (ownerOnly ? 0o077 : plainInput ? 0o002 : 0o022)) !== 0
    || before.size > maxBytes
    // A custody input must belong to the user running the tool, so a file
    // another user planted in a shared (sticky) directory is not trusted.
    || (!plainInput && typeof process.getuid === "function" && before.uid !== process.getuid())
  ) {
    refuse(refusal);
  }
  let fd;
  try {
    fd = openSync(absolute, constants.O_RDONLY | NOFOLLOW | (constants.O_NONBLOCK ?? 0));
  } catch {
    refuse(refusal);
  }
  try {
    const opened = fstatSync(fd);
    if (!opened.isFile() || opened.ino !== before.ino || opened.dev !== before.dev || opened.size !== before.size) refuse(refusal);
    const buffer = Buffer.alloc(before.size + 1);
    let offset = 0;
    while (offset < buffer.length) {
      const read = readSync(fd, buffer, offset, buffer.length - offset, null);
      if (read === 0) break;
      offset += read;
    }
    if (offset !== before.size) refuse(refusal);
    return buffer.subarray(0, offset);
  } finally {
    closeSync(fd);
  }
}

/**
 * A custody input's directory must not let anyone else swap the file: it may
 * not be group- or world-writable unless the sticky bit limits renames and
 * unlinks to the file's owner (as on /tmp). Symlinked ancestors such as
 * macOS /var are resolved first; the directory itself is what is checked.
 */
function assertCustodyParentDirectory(directory, refusal) {
  try {
    const st = statSync(realpathSync(directory));
    if (!st.isDirectory() || ((st.mode & 0o022) !== 0 && (st.mode & 0o1000) === 0)) refuse(refusal);
  } catch (error) {
    if (error instanceof ContractError) throw error;
    refuse(refusal);
  }
}

export function readJsonCustodyFile(filePath, options) {
  const bytes = readCustodyFile(filePath, options);
  try {
    return JSON.parse(utf8Fatal.decode(bytes));
  } catch {
    refuse(options.refusal ?? "input_file_invalid");
  }
}

/** PKCS#8 PEM Ed25519 private key held owner-only (`0600`). */
export function readEd25519PrivateKeyFile(filePath) {
  const pem = readCustodyFile(filePath, { maxBytes: 16_384, ownerOnly: true, refusal: "signing_key_file_invalid" });
  let key;
  try {
    key = createPrivateKey({ key: pem, format: "pem" });
  } catch {
    refuse("signing_key_file_invalid");
  } finally {
    pem.fill(0);
  }
  if (key.asymmetricKeyType !== "ed25519") refuse("signing_key_not_ed25519");
  return key;
}

/** Writes bytes to a NEW file (`O_EXCL | O_NOFOLLOW`) at `mode`. */
export function writeExclusiveFile(filePath, bytes, mode) {
  const fd = openSync(filePath, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | NOFOLLOW, mode);
  try {
    let offset = 0;
    while (offset < bytes.length) offset += writeSync(fd, bytes, offset, bytes.length - offset);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

/** An absolute, normalized, symlink-free directory that is not group/world writable. */
export function assertSafeParentDirectory(directory, refusal) {
  try {
    const st = lstatSync(directory);
    if (!st.isDirectory() || st.isSymbolicLink() || (st.mode & 0o022) !== 0 || realpathSync(directory) !== directory) refuse(refusal);
  } catch (error) {
    if (error instanceof ContractError) throw error;
    refuse(refusal);
  }
}

// ---------------------------------------------------------------------------
// Closed Skill + catalog record validation (ADR-0054 / ADR-0055 shapes)
// ---------------------------------------------------------------------------

export function validSkillCompatibility(value) {
  if (!exactRecord(value, ["pcvRange", "clientHost", "mcpProfile", "requiredAbilities", "bundleFormat", "signatureProfile"])) return false;
  if (!parseSemverRange(value.pcvRange, { requireUpperBound: true }) || !textWithin(value.clientHost, 1, 64)) return false;
  if (!textWithin(value.mcpProfile, 10, 10) || !MCP_DATE_PATTERN.test(value.mcpProfile)) return false;
  if (value.bundleFormat !== SUPPORTED_SKILL_BUNDLE_FORMAT || value.signatureProfile !== SIGNATURE_PROFILE_DSSE_ED25519_JCS) return false;
  if (!Array.isArray(value.requiredAbilities) || value.requiredAbilities.length > 64) return false;
  const seen = new Set();
  for (const ability of value.requiredAbilities) {
    if (!exactRecord(ability, ["abilityId", "schemaVersion"])) return false;
    if (!textWithin(ability.abilityId, 3, 128) || !ABILITY_ID_PATTERN.test(ability.abilityId)) return false;
    if (!integerWithin(ability.schemaVersion, 1, Number.MAX_SAFE_INTEGER) || seen.has(ability.abilityId)) return false;
    seen.add(ability.abilityId);
  }
  return true;
}

/** The closed `data/skill.json` manifest (FR-SKILL-001). */
export function validateSkillManifest(value) {
  const base = ["schemaVersion", "id", "version", "title", "description", "compatibility", "instructions"];
  if (!closedRecord(value, base, ["regressionFixtures"])) return "skill_manifest_invalid";
  if (value.schemaVersion !== 1 || !parseArtifactId(value.id) || !parseSemVer(value.version)) return "skill_manifest_invalid";
  if (!textWithin(value.title, 1, 120) || !value.title.isWellFormed()) return "skill_manifest_invalid";
  if (!textWithin(value.description, 1, 512) || !value.description.isWellFormed()) return "skill_manifest_invalid";
  if (!validSkillCompatibility(value.compatibility)) return "skill_manifest_invalid";
  if (!isNormalizedPayloadPath(value.instructions) || value.instructions === SKILL_MANIFEST_RELATIVE_PATH) return "skill_manifest_invalid";
  if (Object.hasOwn(value, "regressionFixtures")) {
    if (!Array.isArray(value.regressionFixtures) || value.regressionFixtures.length > 64) return "skill_manifest_invalid";
    const seen = new Set();
    for (const fixture of value.regressionFixtures) {
      if (!isNormalizedPayloadPath(fixture) || fixture === SKILL_MANIFEST_RELATIVE_PATH || fixture === value.instructions || seen.has(fixture)) {
        return "skill_manifest_invalid";
      }
      seen.add(fixture);
    }
  }
  return null;
}

function validKeyDescriptor(value) {
  return exactRecord(value, ["keyId", "algorithm", "publicKeyBase64Url", "notBefore", "expiresAt", "revoked"])
    && isValidKeyId(value.keyId)
    && value.algorithm === "ed25519"
    && ed25519PublicKeyFromRaw(value.publicKeyBase64Url) !== null
    && textWithin(value.publicKeyBase64Url, 43, 43)
    && canonicalInstant(value.notBefore)
    && canonicalInstant(value.expiresAt)
    && value.expiresAt > value.notBefore
    && typeof value.revoked === "boolean";
}

export function validateTrustRoot(value) {
  if (!exactRecord(value, ["schemaVersion", "rootVersion", "issuedAt", "expiresAt", "rootThreshold", "rootKeys", "catalogSigningThreshold", "catalogSigningKeys"])) {
    return false;
  }
  if (value.schemaVersion !== 1 || !integerWithin(value.rootVersion, 1, Number.MAX_SAFE_INTEGER)) return false;
  if (!canonicalInstant(value.issuedAt) || !canonicalInstant(value.expiresAt) || value.expiresAt <= value.issuedAt) return false;
  if (!integerWithin(value.rootThreshold, 1, 8) || !integerWithin(value.catalogSigningThreshold, 1, 8)) return false;
  if (!Array.isArray(value.rootKeys) || value.rootKeys.length < 1 || value.rootKeys.length > 8) return false;
  if (!Array.isArray(value.catalogSigningKeys) || value.catalogSigningKeys.length < 1 || value.catalogSigningKeys.length > 16) return false;
  if (value.rootThreshold > value.rootKeys.length || value.catalogSigningThreshold > value.catalogSigningKeys.length) return false;
  const ids = new Set();
  const materials = new Set();
  for (const key of [...value.rootKeys, ...value.catalogSigningKeys]) {
    if (!validKeyDescriptor(key) || ids.has(key.keyId) || materials.has(key.publicKeyBase64Url)) return false;
    ids.add(key.keyId);
    materials.add(key.publicKeyBase64Url);
  }
  return true;
}

const PROTOCOL_PATTERN = /^[a-z0-9]+(?:-[a-z0-9]+)*\/[1-9][0-9]*$/;
const KEBAB_PATTERN = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
export const SUPPORTED_THEME_API_VERSION = "2";

/** Mirrors the core Plugin compatibility grammar (`signed-catalog.ts`). */
export function validPluginCompatibility(value) {
  const hasBroker = exactRecord(value, ["pcvRange", "platformApi", "protocol", "runtime", "configVersion", "brokerProfile", "taskTypes"]);
  if (!hasBroker && !exactRecord(value, ["pcvRange", "platformApi", "protocol", "runtime", "configVersion", "taskTypes"])) return false;
  if (!parseSemverRange(value.pcvRange, { requireUpperBound: true })) return false;
  if (!exactRecord(value.platformApi, ["min", "max"])
    || !integerWithin(value.platformApi.min, 1, Number.MAX_SAFE_INTEGER)
    || !integerWithin(value.platformApi.max, value.platformApi.min, Number.MAX_SAFE_INTEGER)) return false;
  if (!textWithin(value.protocol, 3, 64) || !PROTOCOL_PATTERN.test(value.protocol)) return false;
  if (!exactRecord(value.runtime, ["name", "major"]) || value.runtime.name !== "node" || !integerWithin(value.runtime.major, 1, 1000)) return false;
  if (!integerWithin(value.configVersion, 1, Number.MAX_SAFE_INTEGER)) return false;
  if (hasBroker && !textWithin(value.brokerProfile, 1, 64)) return false;
  if (!Array.isArray(value.taskTypes) || value.taskTypes.length < 1 || value.taskTypes.length > 8) return false;
  const seen = new Set();
  for (const task of value.taskTypes) {
    if (!exactRecord(task, ["taskType", "taskTypeVersion"])) return false;
    if (!textWithin(task.taskType, 1, 64) || !KEBAB_PATTERN.test(task.taskType)
      || !integerWithin(task.taskTypeVersion, 1, Number.MAX_SAFE_INTEGER) || seen.has(task.taskType)) return false;
    seen.add(task.taskType);
  }
  return true;
}

/** Mirrors the core Theme compatibility grammar (`signed-catalog.ts`). */
export function validThemeCompatibility(value) {
  if (!exactRecord(value, ["pcv", "themeApiVersion", "publicProjectionSchema", "bodyFormat", "buildContract"])) return false;
  if (!parseSemVer(value.pcv) || value.themeApiVersion !== SUPPORTED_THEME_API_VERSION) return false;
  return textWithin(value.publicProjectionSchema, 1, 128) && textWithin(value.bodyFormat, 1, 64) && textWithin(value.buildContract, 1, 64);
}

export function isArtifactKind(value) {
  return typeof value === "string" && Object.hasOwn(ARTIFACT_DIGEST_PROFILES, value);
}

/**
 * The closed index artifact record, held to the same grammar the core
 * catalog reader enforces for every kind: one malformed record makes the
 * whole signed index unreadable for every consumer, so it is refused here.
 */
export function validateArtifactRecord(value) {
  const base = ["kind", "id", "version", "publishedAt", "digestRef", "compatibility"];
  if (!closedRecord(value, base, ["distribution"])) return "catalog_artifact_invalid";
  if (!isArtifactKind(value.kind)) return "catalog_artifact_invalid";
  if (!parseArtifactId(value.id) || !parseSemVer(value.version) || !canonicalInstant(value.publishedAt)) return "catalog_artifact_invalid";
  if (!parseDigestRef(value.digestRef, ARTIFACT_DIGEST_PROFILES[value.kind])) return "catalog_artifact_invalid";
  if (Object.hasOwn(value, "distribution")) {
    const distribution = value.distribution;
    if (!closedRecord(distribution, [], ["downloadUrl", "bundleByteLength"])) return "catalog_artifact_invalid";
    if (Object.hasOwn(distribution, "downloadUrl") && !isSafeHttpUri(distribution.downloadUrl)) return "catalog_artifact_invalid";
    if (Object.hasOwn(distribution, "bundleByteLength") && !integerWithin(distribution.bundleByteLength, 1, 268_435_456)) {
      return "catalog_artifact_invalid";
    }
  }
  const compatible = value.kind === "skill" ? validSkillCompatibility(value.compatibility)
    : value.kind === "plugin" ? validPluginCompatibility(value.compatibility)
      : validThemeCompatibility(value.compatibility);
  if (!compatible) return "catalog_artifact_invalid";
  return null;
}

export function validateAdvisoryRecord(value) {
  const required = ["advisoryId", "kind", "artifactId", "severity", "action", "issuedAt", "reason"];
  if (!closedRecord(value, required, ["affectedVersionRange", "affectedDigests"])) return "catalog_advisory_invalid";
  if (!textWithin(value.advisoryId, 16, 32) || !ADVISORY_ID_PATTERN.test(value.advisoryId)) return "catalog_advisory_invalid";
  if (!isArtifactKind(value.kind) || !parseArtifactId(value.artifactId)) return "catalog_advisory_invalid";
  if (!["low", "medium", "high", "critical"].includes(value.severity) || !["warn", "revoke"].includes(value.action)) {
    return "catalog_advisory_invalid";
  }
  if (!canonicalInstant(value.issuedAt) || !textWithin(value.reason, 1, 512)) return "catalog_advisory_invalid";
  const hasRange = Object.hasOwn(value, "affectedVersionRange");
  const hasDigests = Object.hasOwn(value, "affectedDigests");
  if (!hasRange && !hasDigests) return "catalog_advisory_invalid";
  if (hasRange && !parseSemverRange(value.affectedVersionRange)) return "catalog_advisory_invalid";
  if (hasDigests) {
    if (!Array.isArray(value.affectedDigests) || value.affectedDigests.length < 1 || value.affectedDigests.length > 128) {
      return "catalog_advisory_invalid";
    }
    const seen = new Set();
    for (const digestRef of value.affectedDigests) {
      const parsed = parseDigestRef(digestRef, ARTIFACT_DIGEST_PROFILES[value.kind]);
      if (!parsed || seen.has(parsed.digest)) return "catalog_advisory_invalid";
      seen.add(parsed.digest);
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// CLI plumbing shared by the periphery tools
// ---------------------------------------------------------------------------

/**
 * Parses `--flag value` pairs. `repeatable` flags collect arrays, `booleans`
 * take no value. Unknown, duplicate, or dangling flags return `null`.
 */
export function parseFlags(argv, { values, repeatable = [], booleans = [] }) {
  const valueSet = new Set(values);
  const repeatSet = new Set(repeatable);
  const boolSet = new Set(booleans);
  const flags = new Map();
  for (let index = 0; index < argv.length; index += 1) {
    const token = argv[index];
    if (typeof token !== "string" || !token.startsWith("--")) return null;
    const name = token.slice(2);
    if (boolSet.has(name)) {
      if (flags.has(name)) return null;
      flags.set(name, true);
      continue;
    }
    if (!valueSet.has(name) && !repeatSet.has(name)) return null;
    const value = argv[index + 1];
    if (value === undefined || value.length === 0 || value.startsWith("--")) return null;
    index += 1;
    if (repeatSet.has(name)) {
      flags.set(name, [...(flags.get(name) ?? []), value]);
    } else {
      if (flags.has(name)) return null;
      flags.set(name, value);
    }
  }
  return flags;
}

/** Returns true when `metaUrl` is the directly invoked CLI script, resolving npm-bin symlinks. */
export function isCliEntrypoint(metaUrl, argv1 = process.argv[1]) {
  if (typeof argv1 !== "string" || argv1.length === 0) return false;
  const selfPath = fileURLToPath(metaUrl);
  try {
    return realpathSync(path.resolve(argv1)) === realpathSync(selfPath);
  } catch {
    return path.resolve(argv1) === path.resolve(selfPath);
  }
}

export function emitJson(stream, value) {
  stream.write(`${JSON.stringify(value)}\n`);
}
