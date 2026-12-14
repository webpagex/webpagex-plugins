import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { chmodSync, existsSync, linkSync, mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";
import { normalizeCollisionKey } from "../src/lib/wpx-contracts.mjs";
import { runValidateSkillSourceCli, validateSkillSourceDirectory } from "../src/validate-skill-source.mjs";
import { copySkillSource, makeScratchDir } from "./support/pack-test-skill.mjs";

const PKG_ROOT = path.resolve(import.meta.dirname, "..");
const CLI_PATH = path.join(PKG_ROOT, "src", "validate-skill-source.mjs");
const EDITORIAL_DIR = path.join(PKG_ROOT, "skills", "editorial-publish-workflow");
const ASTRO_DIR = path.join(PKG_ROOT, "skills", "astro-content-sync");

function runCli(args, cliPath = CLI_PATH) {
  try {
    const stdout = execFileSync(process.execPath, [cliPath, ...args], {
      encoding: "utf8",
      env: {},
      stdio: ["ignore", "pipe", "pipe"],
      maxBuffer: 8 * 1024 * 1024,
      timeout: 30_000,
    });
    return { status: 0, stdout, stderr: "" };
  } catch (error) {
    if (error.signal || typeof error.status !== "number") {
      throw new Error(`CLI terminated abnormally (${error.signal ?? error.code}): ${error.message}`);
    }
    return {
      status: error.status,
      stdout: String(error.stdout ?? ""),
      stderr: String(error.stderr ?? ""),
    };
  }
}

test("bundled reference Skills pass validateSkillSourceDirectory and --all CLI", () => {
  const editorial = validateSkillSourceDirectory(EDITORIAL_DIR);
  assert.equal(editorial.id, "webpagex/editorial-publish-workflow");
  assert.equal(editorial.version, "1.0.0");

  const astro = validateSkillSourceDirectory(ASTRO_DIR);
  assert.equal(astro.id, "webpagex/astro-content-sync");
  assert.equal(astro.version, "1.0.0");

  const cliAll = runCli(["--all", "--json"]);
  assert.equal(cliAll.status, 0, cliAll.stderr);
  const parsed = JSON.parse(cliAll.stdout);
  assert.equal(parsed.ok, true);
  assert.deepEqual(parsed.validated.map(item => item.id), [
    "webpagex/astro-content-sync",
    "webpagex/editorial-publish-workflow",
  ]);

  const cliSingle = runCli(["--source-dir", EDITORIAL_DIR]);
  assert.equal(cliSingle.status, 0, cliSingle.stderr);
  assert.match(cliSingle.stdout, /^SKILL_SOURCE_OK webpagex\/editorial-publish-workflow@1\.0\.0 files=3\n$/);
});

test("CLI prints help for --help/-h and exits 2 with JSON or plain errors on invalid usage", () => {
  for (const flag of ["--help", "-h"]) {
    const res = runCli([flag]);
    assert.equal(res.status, 0);
    assert.match(res.stdout, /wpx-validate-skill-source --source-dir/);
    assert.equal(res.stderr, "");
  }

  for (const badArgs of [
    [],
    ["--source-dir"],
    ["--unknown"],
    ["--signing-key", "k=/tmp/p"],
    ["--password-file", "/tmp/pw"],
    ["--all", "--source-dir", EDITORIAL_DIR],
    ["--all", "--all"],
  ]) {
    const res = runCli(badArgs);
    assert.equal(res.status, 2, `expected exit 2 for ${JSON.stringify(badArgs)}`);
  }

  const badJson = runCli(["--unknown", "--json"]);
  assert.equal(badJson.status, 2);
  assert.equal(JSON.parse(badJson.stderr).code, "cli_arguments_invalid");
});

test("CLI runs cleanly from a symlinked bin entrypoint", { skip: process.platform === "win32" }, t => {
  const scratch = makeScratchDir(t);
  const binLink = path.join(scratch, "wpx-validate-skill-source");
  symlinkSync(CLI_PATH, binLink);
  const res = runCli(["--source-dir", ASTRO_DIR, "--json"], binLink);
  assert.equal(res.status, 0, res.stderr);
  assert.equal(JSON.parse(res.stdout).validated[0].id, "webpagex/astro-content-sync");
});

test("rejects missing root, missing manifest, unknown manifest fields, and invalid/missing instructions or fixtures", t => {
  const scratch = makeScratchDir(t);
  assert.throws(() => validateSkillSourceDirectory(path.join(scratch, "missing")), { code: "skill_source_missing" });

  // Missing skill.json.
  const noManifestDir = path.join(scratch, "no-manifest");
  copySkillSource(ASTRO_DIR, noManifestDir);
  rmSync(path.join(noManifestDir, "skill.json"));
  assert.throws(() => validateSkillSourceDirectory(noManifestDir), { code: "skill_manifest_missing" });

  // Extra top-level manifest field (`capabilities`) refused fail-closed.
  const badManifestDir = path.join(scratch, "bad-manifest");
  copySkillSource(EDITORIAL_DIR, badManifestDir);
  writeFileSync(path.join(badManifestDir, "skill.json"), JSON.stringify({
    schemaVersion: 1,
    id: "webpagex/test-skill",
    version: "1.0.0",
    title: "Bad",
    description: "Has illegal capability grant",
    compatibility: {
      pcvRange: "^1.0.0",
      clientHost: "wpx-astro",
      mcpProfile: "2026-07-28",
      requiredAbilities: [],
      bundleFormat: "wpx.skill-bundle.v1",
      signatureProfile: "wpx.dsse-ed25519-jcs.v1",
    },
    instructions: "SKILL.md",
    capabilities: ["posts:publish"],
  }), { mode: 0o600 });
  assert.throws(() => validateSkillSourceDirectory(badManifestDir), { code: "skill_manifest_invalid" });

  // Missing instructions file.
  const missingInstrDir = path.join(scratch, "missing-instr");
  copySkillSource(ASTRO_DIR, missingInstrDir);
  rmSync(path.join(missingInstrDir, "SKILL.md"));
  assert.throws(() => validateSkillSourceDirectory(missingInstrDir), { code: "skill_instructions_invalid" });

  // Empty instructions refused.
  const emptyInstrDir = path.join(scratch, "empty-instr");
  copySkillSource(ASTRO_DIR, emptyInstrDir);
  writeFileSync(path.join(emptyInstrDir, "SKILL.md"), "   \n", { mode: 0o600 });
  assert.throws(() => validateSkillSourceDirectory(emptyInstrDir), { code: "skill_instructions_invalid" });

  // Invalid UTF-8 in instructions or extra file refused.
  const badUtf8Dir = path.join(scratch, "bad-utf8");
  copySkillSource(ASTRO_DIR, badUtf8Dir);
  writeFileSync(path.join(badUtf8Dir, "SKILL.md"), Buffer.from([0xff, 0xfe, 0x00]), { mode: 0o600 });
  assert.throws(() => validateSkillSourceDirectory(badUtf8Dir), { code: "skill_instructions_invalid" });

  const badExtraUtf8Dir = path.join(scratch, "bad-extra-utf8");
  copySkillSource(ASTRO_DIR, badExtraUtf8Dir);
  writeFileSync(path.join(badExtraUtf8Dir, "notes.bin"), Buffer.from([0xff, 0xfe, 0x00]), { mode: 0o600 });
  assert.throws(() => validateSkillSourceDirectory(badExtraUtf8Dir), { code: "skill_source_file_invalid" });

  // Missing, empty, invalid JSON, and uppercase .JSON fixtures refused.
  const missingFixDir = path.join(scratch, "missing-fix");
  copySkillSource(ASTRO_DIR, missingFixDir);
  const missingFixManifest = JSON.parse(readFileSync(path.join(missingFixDir, "skill.json"), "utf8"));
  missingFixManifest.regressionFixtures = ["fixtures/missing.json"];
  writeFileSync(path.join(missingFixDir, "skill.json"), JSON.stringify(missingFixManifest), { mode: 0o600 });
  assert.throws(() => validateSkillSourceDirectory(missingFixDir), { code: "skill_fixture_invalid" });

  const emptyFixDir = path.join(scratch, "empty-fix");
  copySkillSource(ASTRO_DIR, emptyFixDir);
  writeFileSync(path.join(emptyFixDir, "fixtures", "astro-push-check.json"), "  \n", { mode: 0o600 });
  assert.throws(() => validateSkillSourceDirectory(emptyFixDir), { code: "skill_fixture_invalid" });

  const badFixtureDir = path.join(scratch, "bad-fixture");
  copySkillSource(ASTRO_DIR, badFixtureDir);
  writeFileSync(path.join(badFixtureDir, "fixtures", "astro-push-check.json"), "{broken", { mode: 0o600 });
  assert.throws(() => validateSkillSourceDirectory(badFixtureDir), { code: "skill_fixture_invalid" });

  const upperMalformedJson = path.join(scratch, "upper-bad-json");
  copySkillSource(ASTRO_DIR, upperMalformedJson);
  writeFileSync(path.join(upperMalformedJson, "fixtures", "BAD.JSON"), "{broken", { mode: 0o600 });
  assert.throws(() => validateSkillSourceDirectory(upperMalformedJson), { code: "skill_fixture_invalid" });
});

test("rejects secret leakage across markdown and JSON (including .JSON and kebab-case) without blocking benign CLI docs", t => {
  const scratch = makeScratchDir(t);

  const pemLeakDir = path.join(scratch, "pem-leak");
  copySkillSource(ASTRO_DIR, pemLeakDir);
  writeFileSync(
    path.join(pemLeakDir, "SKILL.md"),
    "# Bad\n\n-----BEGIN PGP PRIVATE KEY BLOCK-----\nMIIB...\n-----END PGP PRIVATE KEY BLOCK-----\n",
    { mode: 0o600 },
  );
  assert.throws(() => validateSkillSourceDirectory(pemLeakDir), { code: "skill_secret_leak_detected" });

  const headerLeakDir = path.join(scratch, "auth-header-leak");
  copySkillSource(ASTRO_DIR, headerLeakDir);
  writeFileSync(
    path.join(headerLeakDir, "SKILL.md"),
    "# Bad\n\n```json\n{\"Authorization\": \"Bearer top-secret-token-value\"}\n```\n",
    { mode: 0o600 },
  );
  assert.throws(() => validateSkillSourceDirectory(headerLeakDir), { code: "skill_secret_leak_detected" });

  const tokenLeakDir = path.join(scratch, "token-leak");
  copySkillSource(ASTRO_DIR, tokenLeakDir);
  writeFileSync(
    path.join(tokenLeakDir, "SKILL.md"),
    "# Token\n\nghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456\n",
    { mode: 0o600 },
  );
  assert.throws(() => validateSkillSourceDirectory(tokenLeakDir), { code: "skill_secret_leak_detected" });

  const jsonSecretDir = path.join(scratch, "json-secret");
  copySkillSource(ASTRO_DIR, jsonSecretDir);
  writeFileSync(
    path.join(jsonSecretDir, "fixtures", "astro-push-check.json"),
    JSON.stringify({ nested: { applicationPassword: "synthetic-not-allowed" } }),
    { mode: 0o600 },
  );
  assert.throws(() => validateSkillSourceDirectory(jsonSecretDir), { code: "skill_secret_leak_detected" });

  const upperJsonSecretDir = path.join(scratch, "upper-json-secret");
  copySkillSource(ASTRO_DIR, upperJsonSecretDir);
  writeFileSync(
    path.join(upperJsonSecretDir, "fixtures", "LEAK.JSON"),
    JSON.stringify({ nested: { "api-key": "synthetic-not-allowed" } }),
    { mode: 0o600 },
  );
  assert.throws(() => validateSkillSourceDirectory(upperJsonSecretDir), { code: "skill_secret_leak_detected" });

  const bareTokenDir = path.join(scratch, "bare-token-secret");
  copySkillSource(ASTRO_DIR, bareTokenDir);
  writeFileSync(
    path.join(bareTokenDir, "fixtures", "token.json"),
    JSON.stringify({ token: "opaque-value" }),
    { mode: 0o600 },
  );
  assert.throws(() => validateSkillSourceDirectory(bareTokenDir), { code: "skill_secret_leak_detected" });

  // Benign documentation mentioning --password-file and Application Password passes cleanly.
  const benignDir = path.join(scratch, "benign-docs");
  copySkillSource(ASTRO_DIR, benignDir);
  writeFileSync(
    path.join(benignDir, "SKILL.md"),
    "# Auth notes\n\nUse `--password-file` or mention applicationPassword conceptually with maxTokens: 100.\n",
    { mode: 0o600 },
  );
  assert.equal(validateSkillSourceDirectory(benignDir).id, "webpagex/astro-content-sync");
});

test("rejects symlinks, hardlinks, executable bits, empty dirs, and writable directory modes", { skip: process.platform === "win32" }, t => {
  const scratch = makeScratchDir(t);

  const symlinkDir = path.join(scratch, "symlink-child");
  copySkillSource(ASTRO_DIR, symlinkDir);
  symlinkSync("SKILL.md", path.join(symlinkDir, "extra.md"));
  assert.throws(() => validateSkillSourceDirectory(symlinkDir), { code: "skill_source_entry_type_invalid" });

  const hardlinkDir = path.join(scratch, "hardlink-child");
  copySkillSource(ASTRO_DIR, hardlinkDir);
  linkSync(path.join(hardlinkDir, "SKILL.md"), path.join(hardlinkDir, "hardcopy.md"));
  assert.throws(() => validateSkillSourceDirectory(hardlinkDir), { code: "skill_source_file_invalid" });

  const emptySubdir = path.join(scratch, "empty-subdir");
  copySkillSource(ASTRO_DIR, emptySubdir);
  mkdirSync(path.join(emptySubdir, "empty"), { mode: 0o700 });
  assert.throws(() => validateSkillSourceDirectory(emptySubdir), { code: "skill_source_invalid" });

  const stickyRoot = path.join(scratch, "sticky-writable-root");
  copySkillSource(ASTRO_DIR, stickyRoot);
  chmodSync(stickyRoot, 0o1777);
  assert.throws(() => validateSkillSourceDirectory(stickyRoot), { code: "skill_source_invalid" });
  chmodSync(stickyRoot, 0o700);

  const writableSubdir = path.join(scratch, "writable-subdir");
  copySkillSource(ASTRO_DIR, writableSubdir);
  chmodSync(path.join(writableSubdir, "fixtures"), 0o775);
  assert.throws(() => validateSkillSourceDirectory(writableSubdir), { code: "skill_source_invalid" });
  chmodSync(path.join(writableSubdir, "fixtures"), 0o700);

  const execDir = path.join(scratch, "exec-bit");
  copySkillSource(ASTRO_DIR, execDir);
  chmodSync(path.join(execDir, "SKILL.md"), 0o755);
  assert.throws(() => validateSkillSourceDirectory(execDir), { code: "skill_executable_bit_forbidden" });

  const cliFail = runCli(["--source-dir", execDir, "--json"]);
  assert.equal(cliFail.status, 1);
  assert.equal(JSON.parse(cliFail.stderr).code, "skill_executable_bit_forbidden");
});

test("normalizeCollisionKey folds case and NFC/NFD, and rejects colliding files on case-sensitive FS", t => {
  assert.equal(normalizeCollisionKey("SKILL.md"), normalizeCollisionKey("skill.md"));
  assert.equal(normalizeCollisionKey("fixtures/A.json"), normalizeCollisionKey("fixtures/a.json"));
  assert.equal(normalizeCollisionKey("cafe\u0301.md"), normalizeCollisionKey("CAF\u00C9.md"));

  const scratch = makeScratchDir(t);
  writeFileSync(path.join(scratch, "probe"), "", { mode: 0o600 });
  if (existsSync(path.join(scratch, "PROBE"))) {
    t.skip("the scratch file system ignores case in names");
    return;
  }

  const caseDir = path.join(scratch, "case-collision");
  copySkillSource(ASTRO_DIR, caseDir);
  writeFileSync(path.join(caseDir, "skill.md"), "# Duplicate case\n", { mode: 0o600 });
  assert.throws(() => validateSkillSourceDirectory(caseDir), { code: "skill_source_case_collision" });
});

test("runValidateSkillSourceCli refuses symlinked skills root when running --all", { skip: process.platform === "win32" }, t => {
  const scratch = makeScratchDir(t);
  const linkRoot = path.join(scratch, "skills-link");
  symlinkSync(path.join(PKG_ROOT, "skills"), linkRoot);
  let stderr = "";
  const code = runValidateSkillSourceCli(["--all", "--json"], {
    stdout: { write() {} },
    stderr: { write(chunk) { stderr += chunk; } },
    skillsRoot: linkRoot,
  });
  assert.equal(code, 1);
  assert.equal(JSON.parse(stderr).code, "skill_source_invalid");
});
