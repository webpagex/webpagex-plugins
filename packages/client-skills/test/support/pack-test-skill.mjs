import { generateKeyPairSync, randomUUID } from "node:crypto";
import { chmodSync, cpSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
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
  SKILL_BAGIT_TXT,
  SKILL_MANIFEST_RELATIVE_PATH,
  SNAPSHOT_FILE,
  SUPPORTED_SKILL_BUNDLE_FORMAT,
  TRUST_ROOT_FILE,
  canonicalJson,
  compareCodePoints,
  encodeSha512Manifest,
  nowInstant,
  rawEd25519PublicKeyBase64Url,
  sha256Base64Url,
  sha512Hex,
  signDsseEnvelope,
} from "../../src/lib/wpx-contracts.mjs";

const DAY_MS = 24 * 60 * 60 * 1000;

export function makeScratchDir(t, prefix = "wpx-skill-test-") {
  const dir = realpathSync(mkdtempSync(path.join(tmpdir(), prefix)));
  chmodSync(dir, 0o700);
  if (t) {
    t.after(() => rmSync(dir, { recursive: true, force: true }));
  }
  return dir;
}

export function createKeyPair(keyId) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    keyId,
    publicKey,
    privateKey,
    publicKeyBase64Url: rawEd25519PublicKeyBase64Url(publicKey),
  };
}

function collectFiles(rootDir, relative = "", out = new Map()) {
  const dir = relative ? path.join(rootDir, relative) : rootDir;
  const names = readdirSync(dir).sort(compareCodePoints);
  for (const name of names) {
    const rel = relative ? `${relative}/${name}` : name;
    const abs = path.join(rootDir, rel);
    const st = statSync(abs);
    if (st.isDirectory()) collectFiles(rootDir, rel, out);
    else if (st.isFile()) out.set(rel, readFileSync(abs));
  }
  return out;
}

export function copySkillSource(sourceDir, destDir) {
  cpSync(sourceDir, destDir, { recursive: true });
  chmodSync(destDir, 0o700);
  const walk = dir => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const abs = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        chmodSync(abs, 0o700);
        walk(abs);
      } else if (entry.isFile()) {
        chmodSync(abs, 0o600);
      }
    }
  };
  walk(destDir);
}

/** Packs a skill directory into an immutable `wpx.skill-bundle.v1` BagIt bag. */
export function packSkillBagForTest({
  sourceDir,
  bundleDir,
  bundleSigner,
  publishedAt,
  downloadUrl = "https://downloads.example.test/skills/bundle.tar",
}) {
  mkdirSync(bundleDir, { mode: 0o700 });
  const dataDir = path.join(bundleDir, "data");
  mkdirSync(dataDir, { mode: 0o700 });

  const files = collectFiles(sourceDir);
  const manifestRaw = files.get(SKILL_MANIFEST_RELATIVE_PATH);
  if (!manifestRaw) throw new Error("sourceDir missing skill.json");
  const manifest = JSON.parse(manifestRaw.toString("utf8"));
  // Core verifies data/skill.json bytes against canonical JSON form.
  files.set(SKILL_MANIFEST_RELATIVE_PATH, Buffer.from(`${canonicalJson(manifest)}\n`, "utf8"));

  const payloadChecksums = new Map();
  const payloadFiles = [];
  for (const rel of [...files.keys()].sort(compareCodePoints)) {
    const bytes = files.get(rel);
    const outPath = path.join(dataDir, rel);
    mkdirSync(path.dirname(outPath), { recursive: true, mode: 0o700 });
    writeFileSync(outPath, bytes, { mode: 0o600 });
    chmodSync(path.dirname(outPath), 0o700);
    payloadChecksums.set(`data/${rel}`, sha512Hex(bytes));
    payloadFiles.push({
      path: rel,
      size: bytes.length,
      sha256: sha256Base64Url(bytes),
    });
  }

  const manifestBytes = Buffer.from(encodeSha512Manifest(payloadChecksums), "utf8");
  const bagitBytes = Buffer.from(SKILL_BAGIT_TXT, "utf8");
  const manifestSha512 = sha512Hex(manifestBytes);
  const tagManifestBytes = Buffer.from(encodeSha512Manifest(new Map([
    ["bagit.txt", sha512Hex(bagitBytes)],
    ["manifest-sha512.txt", manifestSha512],
  ])), "utf8");
  const tagManifestSha512 = sha512Hex(tagManifestBytes);
  const digestRef = {
    profile: ARTIFACT_DIGEST_PROFILES.skill,
    algorithm: "sha-256",
    digest: sha256Base64Url(tagManifestBytes),
  };

  const attestation = {
    schemaVersion: 1,
    id: manifest.id,
    version: manifest.version,
    bundleFormat: SUPPORTED_SKILL_BUNDLE_FORMAT,
    bundleDigestRef: digestRef,
    manifestSha512,
    tagManifestSha512,
    payloadFiles,
  };

  const envelope = signDsseEnvelope({
    payloadType: DSSE_PAYLOAD_TYPE_SKILL_BUNDLE,
    payload: attestation,
    signers: [bundleSigner],
  });
  const envelopeBytes = Buffer.from(`${canonicalJson(envelope)}\n`, "utf8");

  writeFileSync(path.join(bundleDir, "bagit.txt"), bagitBytes, { mode: 0o600 });
  writeFileSync(path.join(bundleDir, "manifest-sha512.txt"), manifestBytes, { mode: 0o600 });
  writeFileSync(path.join(bundleDir, "bundle.dsse.json"), envelopeBytes, { mode: 0o600 });
  writeFileSync(path.join(bundleDir, "tagmanifest-sha512.txt"), tagManifestBytes, { mode: 0o600 });

  return {
    manifest,
    attestation,
    artifact: {
      kind: "skill",
      id: manifest.id,
      version: manifest.version,
      publishedAt,
      digestRef,
      compatibility: manifest.compatibility,
      distribution: {
        downloadUrl,
        bundleByteLength: bagitBytes.length + manifestBytes.length + envelopeBytes.length + tagManifestBytes.length,
      },
    },
  };
}

export function buildSignedCatalogAndFixture({
  dir,
  sourceDir,
  nowMs = Date.now(),
  rootVersion = 1,
  snapshotVersion = 1,
  advisories = [],
  extraArtifacts = [],
  minRootVersion = 1,
  minSnapshotVersion = 1,
  bundleSignerOverride = null,
}) {
  const rootKey = createKeyPair(`root-${randomUUID().slice(0, 8)}`);
  const signingKey = createKeyPair(`cat-${randomUUID().slice(0, 8)}`);
  const bundleSigner = bundleSignerOverride ?? signingKey;
  const publishedAt = nowInstant(nowMs - DAY_MS);

  const bundleDir = path.join(dir, `bundle-${randomUUID().slice(0, 8)}`);
  const packed = packSkillBagForTest({ sourceDir, bundleDir, bundleSigner, publishedAt });

  const catalogDir = path.join(dir, `catalog-${randomUUID().slice(0, 8)}`);
  mkdirSync(catalogDir, { mode: 0o700 });

  const keyDesc = k => ({
    keyId: k.keyId,
    algorithm: "ed25519",
    publicKeyBase64Url: k.publicKeyBase64Url,
    notBefore: nowInstant(nowMs - DAY_MS),
    expiresAt: nowInstant(nowMs + 30 * DAY_MS),
    revoked: false,
  });

  const trustRootPayload = {
    schemaVersion: 1,
    rootVersion,
    issuedAt: nowInstant(nowMs - DAY_MS),
    expiresAt: nowInstant(nowMs + 30 * DAY_MS),
    rootThreshold: 1,
    rootKeys: [keyDesc(rootKey)],
    catalogSigningThreshold: 1,
    catalogSigningKeys: [keyDesc(signingKey)],
  };
  const indexPayload = {
    schemaVersion: 1,
    catalogVersion: snapshotVersion,
    generatedAt: nowInstant(nowMs - 60_000),
    artifacts: [packed.artifact, ...extraArtifacts],
  };
  const advisoriesPayload = {
    schemaVersion: 1,
    catalogVersion: snapshotVersion,
    generatedAt: nowInstant(nowMs - 60_000),
    advisories,
  };

  const trustRootEnv = signDsseEnvelope({ payloadType: DSSE_PAYLOAD_TYPE_CATALOG_TRUST_ROOT, payload: trustRootPayload, signers: [rootKey] });
  const indexPayloadBytes = Buffer.from(canonicalJson(indexPayload), "utf8");
  const indexEnv = signDsseEnvelope({ payloadType: DSSE_PAYLOAD_TYPE_CATALOG_INDEX, payload: indexPayload, signers: [signingKey] });
  const advisoriesPayloadBytes = Buffer.from(canonicalJson(advisoriesPayload), "utf8");
  const advisoriesEnv = signDsseEnvelope({ payloadType: DSSE_PAYLOAD_TYPE_CATALOG_ADVISORIES, payload: advisoriesPayload, signers: [signingKey] });

  const trustRootBytes = Buffer.from(`${canonicalJson(trustRootEnv)}\n`, "utf8");
  const indexBytes = Buffer.from(`${canonicalJson(indexEnv)}\n`, "utf8");
  const advisoriesBytes = Buffer.from(`${canonicalJson(advisoriesEnv)}\n`, "utf8");

  const snapshotPayload = {
    schemaVersion: 1,
    rootVersion,
    snapshotVersion,
    issuedAt: nowInstant(nowMs - 60_000),
    expiresAt: nowInstant(nowMs + 2 * DAY_MS),
    index: {
      sha256: { profile: CATALOG_METADATA_DIGEST_PROFILES.index, algorithm: "sha-256", digest: sha256Base64Url(indexPayloadBytes) },
      byteLength: indexPayloadBytes.length,
    },
    advisories: {
      sha256: { profile: CATALOG_METADATA_DIGEST_PROFILES.advisories, algorithm: "sha-256", digest: sha256Base64Url(advisoriesPayloadBytes) },
      byteLength: advisoriesPayloadBytes.length,
    },
  };
  const snapshotBytes = Buffer.from(`${canonicalJson(signDsseEnvelope({ payloadType: DSSE_PAYLOAD_TYPE_CATALOG_SNAPSHOT, payload: snapshotPayload, signers: [signingKey] }))}\n`, "utf8");

  writeFileSync(path.join(catalogDir, TRUST_ROOT_FILE), trustRootBytes, { mode: 0o600 });
  writeFileSync(path.join(catalogDir, SNAPSHOT_FILE), snapshotBytes, { mode: 0o600 });
  writeFileSync(path.join(catalogDir, INDEX_FILE), indexBytes, { mode: 0o600 });
  writeFileSync(path.join(catalogDir, ADVISORIES_FILE), advisoriesBytes, { mode: 0o600 });

  const anchorFile = path.join(dir, `anchor-${randomUUID().slice(0, 8)}.json`);
  const anchorJson = {
    rootKeys: [{ keyId: rootKey.keyId, publicKeyBase64Url: rootKey.publicKeyBase64Url }],
    threshold: 1,
    minRootVersion,
    minSnapshotVersion,
  };
  writeFileSync(anchorFile, JSON.stringify(anchorJson, null, 2), { mode: 0o600 });

  const targetFile = path.join(dir, `target-${randomUUID().slice(0, 8)}.json`);
  const targetJson = {
    pcv: "1.0.0",
    clientHost: packed.manifest.compatibility.clientHost,
    mcpProfile: packed.manifest.compatibility.mcpProfile,
    abilities: packed.manifest.compatibility.requiredAbilities,
    bundleFormat: "wpx.skill-bundle.v1",
    signatureProfile: "wpx.dsse-ed25519-jcs.v1",
  };
  writeFileSync(targetFile, JSON.stringify(targetJson, null, 2), { mode: 0o600 });

  return {
    nowIso: nowInstant(nowMs),
    nowMs,
    rootKey,
    signingKey,
    bundleDir,
    catalogDir,
    anchorFile,
    anchorJson,
    targetFile,
    targetJson,
    packed,
    trustRootPayload,
    snapshotPayload,
  };
}
