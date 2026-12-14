import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, linkSync, lstatSync, mkdirSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";
import { verifySkillBundleDirectory } from "../src/lib/skill-bundle-verify.mjs";
import {
  DSSE_PAYLOAD_TYPE_CATALOG_INDEX,
  DSSE_PAYLOAD_TYPE_SKILL_BUNDLE,
  INDEX_FILE,
  SNAPSHOT_FILE,
  canonicalJson,
  encodeSha512Manifest,
  nowInstant,
  sha256Base64Url,
  sha512Hex,
  signDsseEnvelope,
} from "../src/lib/wpx-contracts.mjs";
import { buildSignedCatalogAndFixture, copySkillSource, makeScratchDir } from "./support/pack-test-skill.mjs";

const PKG_ROOT = path.resolve(import.meta.dirname, "..");
const VERIFY_CLI = path.join(PKG_ROOT, "src", "verify-skill-bundle.mjs");
const EDITORIAL_DIR = path.join(PKG_ROOT, "skills", "editorial-publish-workflow");
const ASTRO_DIR = path.join(PKG_ROOT, "skills", "astro-content-sync");
const DAY_MS = 24 * 60 * 60 * 1000;

function runVerifyCli(args, cliPath = VERIFY_CLI) {
  let stdout = "";
  let stderr = "";
  let status = 0;
  try {
    stdout = execFileSync(process.execPath, [cliPath, ...args], {
      encoding: "utf8",
      env: {},
      stdio: ["ignore", "pipe", "pipe"],
      maxBuffer: 8 * 1024 * 1024,
      timeout: 30_000,
    });
  } catch (error) {
    if (error.signal || typeof error.status !== "number") {
      throw new Error(`verify CLI terminated abnormally (${error.signal ?? error.code}): ${error.message}`);
    }
    status = error.status;
    stdout = String(error.stdout ?? "");
    stderr = String(error.stderr ?? "");
  }
  const trimmed = stdout.trim();
  assert.notEqual(trimmed.length, 0, `expected JSON output on stdout, stderr was: ${stderr}`);
  return { status, stdout, stderr, json: JSON.parse(trimmed) };
}

function baseCliArgs(fx, overrides = {}) {
  return [
    "--catalog-dir", overrides.catalogDir ?? fx.catalogDir,
    "--bundle-dir", overrides.bundleDir ?? fx.bundleDir,
    "--trust-anchor", overrides.trustAnchor ?? fx.anchorFile,
    "--skill-id", overrides.skillId ?? fx.packed.manifest.id,
    "--skill-version", overrides.skillVersion ?? fx.packed.manifest.version,
    "--target", overrides.target ?? fx.targetFile,
    "--now", overrides.now ?? fx.nowIso,
  ];
}

test("packs and verifies both bundled reference Skills offline via API, CLI, unpack-dir, and empty env", t => {
  for (const [skillDir, expectedFiles] of [
    [EDITORIAL_DIR, ["SKILL.md", "fixtures/draft-and-publish-check.json", "skill.json"]],
    [ASTRO_DIR, ["SKILL.md", "fixtures/astro-push-check.json", "skill.json"]],
  ]) {
    const dir = makeScratchDir(t);
    const fx = buildSignedCatalogAndFixture({ dir, sourceDir: skillDir });
    const unpackDir = path.join(dir, "unpacked");

    const apiResult = verifySkillBundleDirectory({
      catalogDir: fx.catalogDir,
      bundleDir: fx.bundleDir,
      anchor: { ...fx.anchorJson, now: fx.nowIso },
      skillId: fx.packed.manifest.id,
      skillVersion: fx.packed.manifest.version,
      target: {
        ...fx.targetJson,
        hasAbility: (abilityId, schemaVersion) => fx.targetJson.abilities.some(a => a.abilityId === abilityId && a.schemaVersion === schemaVersion),
      },
    });
    assert.equal(apiResult.ok, true, apiResult.code);

    const cliRes = runVerifyCli([...baseCliArgs(fx), "--unpack-dir", unpackDir]);
    assert.equal(cliRes.status, 0);
    assert.equal(cliRes.json.ok, true);
    assert.equal(cliRes.json.verified.id, fx.packed.manifest.id);

    for (const rel of expectedFiles) {
      const unpackedPath = path.join(unpackDir, rel);
      const bundlePath = path.join(fx.bundleDir, "data", rel);
      assert.deepEqual(readFileSync(unpackedPath), readFileSync(bundlePath), rel);
      if (process.platform !== "win32") {
        assert.equal(lstatSync(unpackedPath).mode & 0o777, 0o600, rel);
      }
    }

    // Reusing existing unpackDir fails closed.
    const existingRes = runVerifyCli([...baseCliArgs(fx), "--unpack-dir", unpackDir]);
    assert.equal(existingRes.status, 1);
    assert.equal(existingRes.json.code, "skill_unpack_target_exists");
  }
});

test("CLI rejects closed credentials, unknown flags, and missing required arguments fail-closed", t => {
  const dir = makeScratchDir(t);
  const fx = buildSignedCatalogAndFixture({ dir, sourceDir: ASTRO_DIR });

  for (const bad of [
    ["--password-file", "/tmp/pw"],
    ["--signing-key", "k=/tmp/k.pem"],
    ["--unknown-flag"],
  ]) {
    const res = runVerifyCli([...baseCliArgs(fx), ...bad]);
    assert.equal(res.status, 1);
    assert.equal(res.json.ok, false);
    assert.equal(res.json.code, "cli_arguments_invalid");
  }

  const missingTarget = runVerifyCli(["--catalog-dir", fx.catalogDir]);
  assert.equal(missingTarget.status, 1);
  assert.equal(missingTarget.json.code, "cli_arguments_missing");
});

test("CLI runs cleanly via a symlinked bin entrypoint", { skip: process.platform === "win32" }, t => {
  const dir = makeScratchDir(t);
  const fx = buildSignedCatalogAndFixture({ dir, sourceDir: ASTRO_DIR });
  const binLink = path.join(dir, "wpx-verify-skill");
  symlinkSync(VERIFY_CLI, binLink);

  const okRes = runVerifyCli(baseCliArgs(fx), binLink);
  assert.equal(okRes.status, 0);
  assert.equal(okRes.json.ok, true);
  assert.equal(okRes.json.verified.id, "webpagex/astro-content-sync");
});

test("enforces all 6 fail-closed FR-SKILL-003 compatibility axes with exact axis labels", t => {
  const dir = makeScratchDir(t);
  const fx = buildSignedCatalogAndFixture({ dir, sourceDir: EDITORIAL_DIR });

  const checks = [
    ["pcv_mismatch", { ...fx.targetJson, pcv: "2.0.0" }, "skill_incompatible_pcv", "pcv"],
    ["clientHost_mismatch", { ...fx.targetJson, clientHost: "other-host" }, "skill_incompatible_client_host", "client_host"],
    ["mcpProfile_mismatch", { ...fx.targetJson, mcpProfile: "2026-01-01" }, "skill_incompatible_mcp_profile", "mcp_profile"],
    ["abilities_missing", { ...fx.targetJson, abilities: [{ abilityId: "core/get-site", schemaVersion: 1 }] }, "skill_incompatible_required_abilities", "required_abilities"],
    ["bundleFormat_mismatch", { ...fx.targetJson, bundleFormat: "wpx.skill-bundle.v2" }, "skill_incompatible_bundle_format", "bundle_format"],
    ["signatureProfile_mismatch", { ...fx.targetJson, signatureProfile: "other.sig.v1" }, "skill_incompatible_signature_profile", "signature_profile"],
  ];

  for (const [label, targetObj, expectedCode, expectedAxis] of checks) {
    const targetFile = path.join(dir, `target-${label}.json`);
    writeFileSync(targetFile, JSON.stringify(targetObj), { mode: 0o600 });
    const res = runVerifyCli(baseCliArgs(fx, { target: targetFile }));
    assert.equal(res.status, 1, label);
    assert.equal(res.json.ok, false, label);
    assert.equal(res.json.code, expectedCode, label);
    assert.equal(res.json.axis, expectedAxis, label);
  }
});

test("enforces version-range and digest revocation, warnings with --allow-advisory-warnings, and cross-kind advisory isolation", t => {
  const nowMs = Date.now();
  const baseAdvisory = {
    advisoryId: "WPX-ADV-2026-0001",
    artifactId: "webpagex/editorial-publish-workflow",
    severity: "high",
    issuedAt: nowInstant(nowMs - 60_000),
    reason: "Test advisory isolation and revocation",
    affectedVersionRange: ">=1.0.0 <2.0.0",
  };

  // 1. Skill revoke advisory by version range refuses.
  const dirRevoke = makeScratchDir(t);
  const fxRevoke = buildSignedCatalogAndFixture({
    dir: dirRevoke,
    sourceDir: EDITORIAL_DIR,
    nowMs,
    advisories: [{ ...baseAdvisory, kind: "skill", action: "revoke" }],
  });
  const revokedRes = runVerifyCli(baseCliArgs(fxRevoke));
  assert.equal(revokedRes.status, 1);
  assert.equal(revokedRes.json.code, "skill_revoked");

  // 2. Skill revoke advisory by exact affectedDigests refuses.
  const dirDigestRev = makeScratchDir(t);
  const preFx = buildSignedCatalogAndFixture({ dir: dirDigestRev, sourceDir: EDITORIAL_DIR, nowMs });
  const digestAdv = {
    advisoryId: "WPX-ADV-2026-0002",
    kind: "skill",
    artifactId: "webpagex/editorial-publish-workflow",
    severity: "critical",
    action: "revoke",
    issuedAt: nowInstant(nowMs - 60_000),
    reason: "Revoked by bundle DigestRef",
    affectedDigests: [preFx.packed.artifact.digestRef],
  };
  const updatedAdvBytes = Buffer.from(canonicalJson({ schemaVersion: 1, catalogVersion: 1, generatedAt: nowInstant(nowMs - 60_000), advisories: [digestAdv] }), "utf8");
  const updatedIdxBytes = readFileSync(path.join(preFx.catalogDir, INDEX_FILE));
  const updatedIdxPayload = Buffer.from(canonicalJson(JSON.parse(Buffer.from(JSON.parse(updatedIdxBytes.toString("utf8")).payload, "base64url").toString("utf8"))), "utf8");
  const updatedSnap = {
    ...preFx.snapshotPayload,
    index: { ...preFx.snapshotPayload.index, sha256: { ...preFx.snapshotPayload.index.sha256, digest: sha256Base64Url(updatedIdxPayload) }, byteLength: updatedIdxPayload.length },
    advisories: { ...preFx.snapshotPayload.advisories, sha256: { ...preFx.snapshotPayload.advisories.sha256, digest: sha256Base64Url(updatedAdvBytes) }, byteLength: updatedAdvBytes.length },
  };
  writeFileSync(path.join(preFx.catalogDir, "advisories.dsse.json"), `${canonicalJson(signDsseEnvelope({ payloadType: "application/vnd.webpagex.catalog-advisories.v1+json", payload: JSON.parse(updatedAdvBytes.toString("utf8")), signers: [preFx.signingKey] }))}\n`, { mode: 0o600 });
  writeFileSync(path.join(preFx.catalogDir, SNAPSHOT_FILE), `${canonicalJson(signDsseEnvelope({ payloadType: "application/vnd.webpagex.catalog-snapshot.v1+json", payload: updatedSnap, signers: [preFx.signingKey] }))}\n`, { mode: 0o600 });
  const digestRevRes = runVerifyCli(baseCliArgs(preFx));
  assert.equal(digestRevRes.status, 1);
  assert.equal(digestRevRes.json.code, "skill_revoked");

  // 3. Skill warn advisory fails unless --allow-advisory-warnings is given.
  const dirWarn = makeScratchDir(t);
  const fxWarn = buildSignedCatalogAndFixture({
    dir: dirWarn,
    sourceDir: EDITORIAL_DIR,
    nowMs,
    advisories: [{ ...baseAdvisory, kind: "skill", action: "warn" }],
  });
  const blockedWarn = runVerifyCli(baseCliArgs(fxWarn));
  assert.equal(blockedWarn.status, 1);
  assert.equal(blockedWarn.json.code, "skill_advisory_blocked");

  const allowedWarn = runVerifyCli([...baseCliArgs(fxWarn), "--allow-advisory-warnings"]);
  assert.equal(allowedWarn.status, 0);
  assert.equal(allowedWarn.json.ok, true);
  assert.equal(allowedWarn.json.verified.advisories.length, 1);

  // 4. Plugin revoke advisory with the same artifactId does NOT revoke the Skill.
  const dirPluginAdv = makeScratchDir(t);
  const fxPluginAdv = buildSignedCatalogAndFixture({
    dir: dirPluginAdv,
    sourceDir: EDITORIAL_DIR,
    nowMs,
    advisories: [{ ...baseAdvisory, kind: "plugin", action: "revoke" }],
  });
  const clearSkill = runVerifyCli(baseCliArgs(fxPluginAdv));
  assert.equal(clearSkill.status, 0);
  assert.equal(clearSkill.json.ok, true);
});

test("rejects catalog expiry/rollback, identity/digest/compatibility mismatch, and DSSE tampers", t => {
  const dir = makeScratchDir(t);
  const fx = buildSignedCatalogAndFixture({ dir, sourceDir: ASTRO_DIR });

  // 1. Stale snapshot (past expiresAt).
  const expiredSnapRes = runVerifyCli(baseCliArgs(fx, { now: nowInstant(fx.nowMs + 5 * DAY_MS) }));
  assert.equal(expiredSnapRes.status, 1);
  assert.equal(expiredSnapRes.json.code, "catalog_snapshot_expired");

  // 2. Expired trust root.
  const expiredRootRes = runVerifyCli(baseCliArgs(fx, { now: nowInstant(fx.nowMs + 45 * DAY_MS) }));
  assert.equal(expiredRootRes.status, 1);
  assert.equal(expiredRootRes.json.code, "catalog_root_expired");

  // 3. Root rollback (`minRootVersion: 2`).
  const rollbackAnchor = path.join(dir, "rollback-anchor.json");
  writeFileSync(rollbackAnchor, JSON.stringify({ ...fx.anchorJson, minRootVersion: 2 }), { mode: 0o600 });
  const rollbackRes = runVerifyCli(baseCliArgs(fx, { trustAnchor: rollbackAnchor }));
  assert.equal(rollbackRes.status, 1);
  assert.equal(rollbackRes.json.code, "catalog_root_rollback");

  // 4. Skill not in catalog.
  const missingSkillRes = runVerifyCli(baseCliArgs(fx, { skillId: "webpagex/other-skill" }));
  assert.equal(missingSkillRes.status, 1);
  assert.equal(missingSkillRes.json.code, "skill_not_in_catalog");

  // 4b. Attestation identity mismatch vs catalog entry.
  const dirIdMismatch = makeScratchDir(t);
  const fxIdMismatch = buildSignedCatalogAndFixture({ dir: dirIdMismatch, sourceDir: ASTRO_DIR, nowMs: fx.nowMs });
  const idMismatchAtt = { ...fxIdMismatch.packed.attestation, id: "webpagex/other-skill" };
  const idMismatchEnv = signDsseEnvelope({
    payloadType: DSSE_PAYLOAD_TYPE_SKILL_BUNDLE,
    payload: idMismatchAtt,
    signers: [fxIdMismatch.signingKey],
  });
  writeFileSync(path.join(fxIdMismatch.bundleDir, "bundle.dsse.json"), `${canonicalJson(idMismatchEnv)}\n`, { mode: 0o600 });
  const idMismatchRes = runVerifyCli(baseCliArgs(fxIdMismatch));
  assert.equal(idMismatchRes.status, 1);
  assert.equal(idMismatchRes.json.code, "skill_identity_mismatch");

  // 5. Digest mismatch: another signed valid bundle substituted for catalog's DigestRef.
  const dirOther = makeScratchDir(t);
  const modSource = path.join(dirOther, "mod-src");
  copySkillSource(ASTRO_DIR, modSource);
  writeFileSync(path.join(modSource, "SKILL.md"), "# Different bundle bytes\n", { mode: 0o600 });
  const fxOther = buildSignedCatalogAndFixture({
    dir: dirOther,
    sourceDir: modSource,
    nowMs: fx.nowMs,
    bundleSignerOverride: fx.signingKey,
  });
  const digestMismatchRes = runVerifyCli(baseCliArgs(fx, { bundleDir: fxOther.bundleDir }));
  assert.equal(digestMismatchRes.status, 1);
  assert.equal(digestMismatchRes.json.code, "skill_digest_mismatch");

  // 6. Forged bundle with illegal `capabilities` grant inside `data/skill.json`.
  const forgedCatalogScratch = path.join(dir, "forged-cat");
  mkdirSync(forgedCatalogScratch, { mode: 0o700 });
  const forgedSource = path.join(dir, "forged-source");
  copySkillSource(ASTRO_DIR, forgedSource);
  const forgedManifest = JSON.parse(readFileSync(path.join(forgedSource, "skill.json"), "utf8"));
  forgedManifest.capabilities = ["core:admin"];
  writeFileSync(path.join(forgedSource, "skill.json"), JSON.stringify(forgedManifest), { mode: 0o600 });
  const forgedCat = buildSignedCatalogAndFixture({
    dir: forgedCatalogScratch,
    sourceDir: forgedSource,
    nowMs: fx.nowMs,
  });
  const forgedRes = runVerifyCli(baseCliArgs(forgedCat));
  assert.equal(forgedRes.status, 1);
  assert.equal(forgedRes.json.code, "skill_manifest_invalid");

  // 7. Catalog-compatibility mismatch: catalog says different clientHost than signed manifest.
  const dirCompat = makeScratchDir(t);
  const fxCompat = buildSignedCatalogAndFixture({ dir: dirCompat, sourceDir: ASTRO_DIR, nowMs: fx.nowMs });
  const compatIdxPayload = {
    schemaVersion: 1,
    catalogVersion: 1,
    generatedAt: nowInstant(fxCompat.nowMs - 60_000),
    artifacts: [{
      ...fxCompat.packed.artifact,
      compatibility: { ...fxCompat.packed.artifact.compatibility, clientHost: "other-host" },
    }],
  };
  const compatIdxBytes = Buffer.from(canonicalJson(compatIdxPayload), "utf8");
  const compatAdvBytes = Buffer.from(canonicalJson({ schemaVersion: 1, catalogVersion: 1, generatedAt: nowInstant(fxCompat.nowMs - 60_000), advisories: [] }), "utf8");
  const compatSnapPayload = {
    ...fxCompat.snapshotPayload,
    index: { ...fxCompat.snapshotPayload.index, sha256: { ...fxCompat.snapshotPayload.index.sha256, digest: sha256Base64Url(compatIdxBytes) }, byteLength: compatIdxBytes.length },
    advisories: { ...fxCompat.snapshotPayload.advisories, sha256: { ...fxCompat.snapshotPayload.advisories.sha256, digest: sha256Base64Url(compatAdvBytes) }, byteLength: compatAdvBytes.length },
  };
  writeFileSync(path.join(fxCompat.catalogDir, INDEX_FILE), `${canonicalJson(signDsseEnvelope({ payloadType: DSSE_PAYLOAD_TYPE_CATALOG_INDEX, payload: compatIdxPayload, signers: [fxCompat.signingKey] }))}\n`, { mode: 0o600 });
  writeFileSync(path.join(fxCompat.catalogDir, SNAPSHOT_FILE), `${canonicalJson(signDsseEnvelope({ payloadType: "application/vnd.webpagex.catalog-snapshot.v1+json", payload: compatSnapPayload, signers: [fxCompat.signingKey] }))}\n`, { mode: 0o600 });
  const compatTarget = path.join(dirCompat, "target-other-host.json");
  writeFileSync(compatTarget, JSON.stringify({ ...fxCompat.targetJson, clientHost: "other-host" }), { mode: 0o600 });
  const compatRes = runVerifyCli(baseCliArgs(fxCompat, { target: compatTarget }));
  assert.equal(compatRes.status, 1);
  assert.equal(compatRes.json.code, "skill_catalog_compatibility_mismatch");

  // 8. Catalog index envelope substituted in place of bundle.dsse.json.
  const dirSwap = makeScratchDir(t);
  const fxSwap = buildSignedCatalogAndFixture({ dir: dirSwap, sourceDir: ASTRO_DIR });
  writeFileSync(path.join(fxSwap.bundleDir, "bundle.dsse.json"), readFileSync(path.join(fxSwap.catalogDir, INDEX_FILE)), { mode: 0o600 });
  const swapRes = runVerifyCli(baseCliArgs(fxSwap));
  assert.equal(swapRes.status, 1);
  assert.equal(swapRes.json.code, "skill_attestation_invalid");

  // 9. Signed by wrong key (root key instead of catalog signing key) fails signature.
  const dirBadSig = makeScratchDir(t);
  const fxBadSig = buildSignedCatalogAndFixture({ dir: dirBadSig, sourceDir: ASTRO_DIR });
  const badEnv = signDsseEnvelope({
    payloadType: DSSE_PAYLOAD_TYPE_SKILL_BUNDLE,
    payload: fxBadSig.packed.attestation,
    signers: [fxBadSig.rootKey],
  });
  writeFileSync(path.join(fxBadSig.bundleDir, "bundle.dsse.json"), Buffer.from(`${canonicalJson(badEnv)}\n`, "utf8"), { mode: 0o600 });
  const badSigRes = runVerifyCli(baseCliArgs(fxBadSig));
  assert.equal(badSigRes.status, 1);
  assert.equal(badSigRes.json.code, "skill_signature_invalid");
});

test("rejects payload, manifest, tagmanifest, bagit.txt, layout, empty-dir, and attestation case-collision tampers", t => {
  // 1. Edited payload bytes with original manifests -> skill_payload_digest_mismatch.
  const dirTamper = makeScratchDir(t);
  const fxTamper = buildSignedCatalogAndFixture({ dir: dirTamper, sourceDir: ASTRO_DIR });
  writeFileSync(path.join(fxTamper.bundleDir, "data", "SKILL.md"), "# Tampered\n", { mode: 0o600 });
  assert.equal(runVerifyCli(baseCliArgs(fxTamper)).json.code, "skill_payload_digest_mismatch");

  // 2. Edited manifest-sha512.txt -> skill_tagmanifest_mismatch.
  const dirMan = makeScratchDir(t);
  const fxMan = buildSignedCatalogAndFixture({ dir: dirMan, sourceDir: ASTRO_DIR });
  writeFileSync(path.join(fxMan.bundleDir, "manifest-sha512.txt"), `${"0".repeat(128)}  data/SKILL.md\n`, { mode: 0o600 });
  assert.equal(runVerifyCli(baseCliArgs(fxMan)).json.code, "skill_tagmanifest_mismatch");

  // 3. Edited tagmanifest-sha512.txt -> skill_tagmanifest_mismatch.
  const dirTag = makeScratchDir(t);
  const fxTag = buildSignedCatalogAndFixture({ dir: dirTag, sourceDir: ASTRO_DIR });
  writeFileSync(path.join(fxTag.bundleDir, "tagmanifest-sha512.txt"), encodeSha512Manifest(new Map([
    ["bagit.txt", "0".repeat(128)],
    ["manifest-sha512.txt", sha512Hex(readFileSync(path.join(fxTag.bundleDir, "manifest-sha512.txt")))],
  ])), { mode: 0o600 });
  assert.equal(runVerifyCli(baseCliArgs(fxTag)).json.code, "skill_tagmanifest_mismatch");

  // 4. Edited bagit.txt -> skill_bagit_invalid.
  const dirBagit = makeScratchDir(t);
  const fxBagit = buildSignedCatalogAndFixture({ dir: dirBagit, sourceDir: ASTRO_DIR });
  writeFileSync(path.join(fxBagit.bundleDir, "bagit.txt"), "BagIt-Version: 0.97\nTag-File-Character-Encoding: UTF-8\n", { mode: 0o600 });
  assert.equal(runVerifyCli(baseCliArgs(fxBagit)).json.code, "skill_bagit_invalid");

  // 5. Unlisted file inside data/ -> skill_inventory_invalid.
  const dirUnlisted = makeScratchDir(t);
  const fxUnlisted = buildSignedCatalogAndFixture({ dir: dirUnlisted, sourceDir: ASTRO_DIR });
  writeFileSync(path.join(fxUnlisted.bundleDir, "data", "extra.md"), "# Extra\n", { mode: 0o600 });
  assert.equal(runVerifyCli(baseCliArgs(fxUnlisted)).json.code, "skill_inventory_invalid");

  // 6. Extra top-level file -> skill_inventory_invalid.
  const dirTop = makeScratchDir(t);
  const fxTop = buildSignedCatalogAndFixture({ dir: dirTop, sourceDir: ASTRO_DIR });
  writeFileSync(path.join(fxTop.bundleDir, "bag-info.txt"), "Source-Organization: test\n", { mode: 0o600 });
  assert.equal(runVerifyCli(baseCliArgs(fxTop)).json.code, "skill_inventory_invalid");

  // 7. Empty subdirectory inside data/ -> skill_inventory_invalid.
  const dirEmptySub = makeScratchDir(t);
  const fxEmptySub = buildSignedCatalogAndFixture({ dir: dirEmptySub, sourceDir: ASTRO_DIR });
  mkdirSync(path.join(fxEmptySub.bundleDir, "data", "empty"), { mode: 0o700 });
  assert.equal(runVerifyCli(baseCliArgs(fxEmptySub)).json.code, "skill_inventory_invalid");

  // 8. In-memory case collision in codepoint-sorted bundle.dsse.json payloadFiles -> skill_attestation_invalid (runs even on APFS).
  const dirCaseAtt = makeScratchDir(t);
  const fxCaseAtt = buildSignedCatalogAndFixture({ dir: dirCaseAtt, sourceDir: ASTRO_DIR });
  const badAtt = {
    ...fxCaseAtt.packed.attestation,
    payloadFiles: [
      ...fxCaseAtt.packed.attestation.payloadFiles,
      { path: "skill.md", size: 10, sha256: "A".repeat(43) },
    ].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0)),
  };
  const badCaseEnv = signDsseEnvelope({
    payloadType: DSSE_PAYLOAD_TYPE_SKILL_BUNDLE,
    payload: badAtt,
    signers: [fxCaseAtt.signingKey],
  });
  writeFileSync(path.join(fxCaseAtt.bundleDir, "bundle.dsse.json"), `${canonicalJson(badCaseEnv)}\n`, { mode: 0o600 });
  assert.equal(runVerifyCli(baseCliArgs(fxCaseAtt)).json.code, "skill_attestation_invalid");
});

test("rejects symlink, hardlink, writable mode, and executable bit planted inside a verified bag", { skip: process.platform === "win32" }, t => {
  const dirExec = makeScratchDir(t);
  const fxExec = buildSignedCatalogAndFixture({ dir: dirExec, sourceDir: ASTRO_DIR });
  chmodSync(path.join(fxExec.bundleDir, "data", "SKILL.md"), 0o755);
  assert.equal(runVerifyCli(baseCliArgs(fxExec)).json.code, "skill_executable_bit_forbidden");

  const dirMode = makeScratchDir(t);
  const fxMode = buildSignedCatalogAndFixture({ dir: dirMode, sourceDir: ASTRO_DIR });
  chmodSync(path.join(fxMode.bundleDir, "data", "SKILL.md"), 0o664);
  assert.equal(runVerifyCli(baseCliArgs(fxMode)).json.code, "skill_file_mode_invalid");

  const dirHard = makeScratchDir(t);
  const fxHard = buildSignedCatalogAndFixture({ dir: dirHard, sourceDir: ASTRO_DIR });
  linkSync(path.join(fxHard.bundleDir, "data", "SKILL.md"), path.join(fxHard.bundleDir, "data", "hard.md"));
  assert.equal(runVerifyCli(baseCliArgs(fxHard)).json.code, "skill_hardlink_invalid");

  const dirSym = makeScratchDir(t);
  const fxSym = buildSignedCatalogAndFixture({ dir: dirSym, sourceDir: ASTRO_DIR });
  symlinkSync("SKILL.md", path.join(fxSym.bundleDir, "data", "alias.md"));
  assert.equal(runVerifyCli(baseCliArgs(fxSym)).json.code, "skill_entry_type_invalid");
});

test("vendored files match SHA-256 digests recorded in UPSTREAM.json", () => {
  const lock = JSON.parse(readFileSync(path.join(PKG_ROOT, "UPSTREAM.json"), "utf8"));
  assert.equal(lock.files.length, 10);
  for (const item of lock.files) {
    const actual = createHash("sha256").update(readFileSync(path.join(PKG_ROOT, item.vendored))).digest("hex");
    assert.equal(actual, item.sha256, item.vendored);
  }
});
