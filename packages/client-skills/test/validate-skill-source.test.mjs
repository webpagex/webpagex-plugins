import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { chmodSync, existsSync, linkSync, mkdirSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";
import { SKILL_BUNDLE_LIMITS, normalizeCollisionKey } from "../src/lib/wpx-contracts.mjs";
import { runValidateSkillSourceCli, validateSkillSourceDirectory } from "../src/validate-skill-source.mjs";
import { copySkillSource, makeScratchDir } from "./support/pack-test-skill.mjs";

const PKG_ROOT = path.resolve(import.meta.dirname, "..");
const CLI_PATH = path.join(PKG_ROOT, "src", "validate-skill-source.mjs");
const EDITORIAL_DIR = path.join(PKG_ROOT, "skills", "editorial-publish-workflow");
const ASTRO_DIR = path.join(PKG_ROOT, "skills", "astro-content-sync");

function stageBundledSkills(scratch) {
  const rawRoot = path.join(PKG_ROOT, "skills");
  const skillsRoot = path.join(scratch, "skills");
  mkdirSync(skillsRoot, { mode: 0o700 });
  for (const entry of readdirSync(rawRoot, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      copySkillSource(path.join(rawRoot, entry.name), path.join(skillsRoot, entry.name));
    }
  }
  chmodSync(skillsRoot, 0o700);
  return {
    skillsRoot,
    editorialDir: path.join(skillsRoot, "editorial-publish-workflow"),
    astroDir: path.join(skillsRoot, "astro-content-sync"),
  };
}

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

test("bundled reference Skills pass validateSkillSourceDirectory and --all CLI", t => {
  const staged = stageBundledSkills(makeScratchDir(t));
  const editorial = validateSkillSourceDirectory(staged.editorialDir);
  assert.equal(editorial.id, "webpagex/editorial-publish-workflow");
  assert.equal(editorial.version, "1.0.0");

  const astro = validateSkillSourceDirectory(staged.astroDir);
  assert.equal(astro.id, "webpagex/astro-content-sync");
  assert.equal(astro.version, "1.0.0");

  let stdout = "";
  let stderr = "";
  const exitCode = runValidateSkillSourceCli(["--all", "--json"], {
    stdout: { write(chunk) { stdout += chunk; } },
    stderr: { write(chunk) { stderr += chunk; } },
    skillsRoot: staged.skillsRoot,
  });
  assert.equal(exitCode, 0, stderr);
  const parsed = JSON.parse(stdout);
  assert.equal(parsed.ok, true);
  assert.deepEqual(parsed.validated.map(item => item.id), [
    "webpagex/astro-content-sync",
    "webpagex/editorial-publish-workflow",
  ]);

  const cliSingle = runCli(["--source-dir", staged.editorialDir]);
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
  const staged = stageBundledSkills(scratch);
  const binLink = path.join(scratch, "wpx-validate-skill-source");
  symlinkSync(CLI_PATH, binLink);
  const res = runCli(["--source-dir", staged.astroDir, "--json"], binLink);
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

  // Benign documentation mentioning --password-file, Application Password, null JSON secret fields, and kebab words passes cleanly.
  const benignDir = path.join(scratch, "benign-docs");
  copySkillSource(ASTRO_DIR, benignDir);
  writeFileSync(
    path.join(benignDir, "SKILL.md"),
    [
      "# Auth notes",
      "",
      "Use `--password-file` or mention applicationPassword conceptually with maxTokens: 100.",
      "Kebab identifier `task-sk-12345678901234567890` is not a secret.",
      "password: null # later",
      "password:   ",
      "credentials: \t",
      "credentials:",
      "  token: null",
      "token: \"\"",
      "secret: # placeholder only",
      "Token: required for push",
      "- Password: stored in --password-file, never inline",
      "Authorization: Bearer x",
      "PASSWORD=$WPX_PW",
      "api_key: <your-api-key>",
      "api_key: <YOUR_API_KEY>",
      "API_KEY=<your-api-key>",
      "The shape is `{id: string, token: string}`.",
      "Inputs (name, secret: none) are optional.",
      "Returns the id, token: the session token for later.",
      "See {a: 1}, token: the session token for later.",
      "See {a: 1}, token: the session token, and {b: 2}",
      "Inline {\"token\": null}, {\"password\": {}}, {token: <token>}, {password: none # doc comment}, {\"api_key\": \"<your-api-key>\"}, and auth: { password: null }",
      "```json",
      "{",
      "  \"token\": null,",
      "  \"other\": \"ok\"",
      "}",
      "```",
      "",
    ].join("\n"),
    { mode: 0o600 },
  );
  writeFileSync(
    path.join(benignDir, "fixtures", "benign-fields.json"),
    JSON.stringify({
      apikey: null,
      APIKEY: "",
      token: null,
      password: "",
      credentials: { token: null },
      passwordFile: "/run/secrets/pw",
      possessionId: "pos-123",
      possession_id: "pos-456",
      obsessionId: "obs-1",
      maxTokens: 100,
    }),
    { mode: 0o600 },
  );
  assert.equal(validateSkillSourceDirectory(benignDir).id, "webpagex/astro-content-sync");

  // Expanded leaked secret formats (WebpageX App Passwords, AWS AKIA/ASIA, npm_, sk_live_, gho_/ghs_, xoxb-, AIza, curl -u, YAML/env/inline, prefixed & flat JSON keys).
  const secretSamples = [
    ["app-password", "SKILL.md", `v1.019b0000-0000-7000-8000-0000000000aa.${"A".repeat(43)}\n`],
    ["legacy-app-password", "SKILL.md", `wpx1.${"a".repeat(24)}\n`],
    ["aws-asia", "SKILL.md", "ASIA0123456789ABCDEF\n"],
    ["npm-token", "SKILL.md", `npm_${"A".repeat(36)}\n`],
    ["stripe-live", "SKILL.md", `sk_live_${"a".repeat(24)}\n`],
    ["gho-token", "SKILL.md", `gho_${"A".repeat(36)}\n`],
    ["ghs-token", "SKILL.md", `ghs_${"B".repeat(36)}\n`],
    ["slack-bot", "SKILL.md", `xoxb-${"1234567890-abcdef".repeat(2)}\n`],
    ["slack-short", "SKILL.md", "xoxp-1234567890\n"],
    ["google-api", "SKILL.md", `AIza${"0123456789ABCDEFGHIJKLMNO_pqrstuvwx"}\n`],
    ["curl-short-u", "SKILL.md", "curl -u admin:synthetic-pw https://example.test/api\n"],
    ["curl-attached-u", "SKILL.md", "curl -uadmin:synthetic-pw https://example.test/api\n"],
    ["curl-long-user", "SKILL.md", "curl --user=alice:synthetic-pw https://example.test/api\n"],
    ["yaml-password", "SKILL.md", "password: synthetic-secret-value\n"],
    ["yaml-next-line", "SKILL.md", "password:\n  hunter2\n"],
    ["yaml-next-line-colon", "SKILL.md", "password:\n  admin:hunter2\n"],
    ["yaml-next-line-url", "SKILL.md", "token:\n  https://example.test/secret\n"],
    ["yaml-next-line-list-colon", "SKILL.md", "password:\n  - user:hunter2\n"],
    ["yaml-next-line-list", "SKILL.md", "token:\n  - secretval\n"],
    ["yaml-next-line-list-second", "SKILL.md", "token:\n  - null\n  - hunter2\n"],
    ["env-export", "SKILL.md", "export WP_APP_PASSWORD=hunter2\n"],
    ["env-bare", "SKILL.md", "PASSWORD=hunter2\n"],
    ["inline-json", "SKILL.md", "Inline {\"password\":\"x\"} example\n"],
    ["inline-nested-json", "SKILL.md", "{\"auth\":{\"password\":\"x\"}}\n"],
    ["inline-nested-array-json", "SKILL.md", "{\"a\":[{\"password\":\"x\"}]}\n"],
    ["inline-flow", "SKILL.md", "auth: { password: x }\n"],
    ["inline-nested-flow", "SKILL.md", "auth: { nested: { password: x } }\n"],
    ["inline-escaped-single-quote", "SKILL.md", "{msg: 'it\\'s ok', password: 'secret'}\n"],
    ["md-inline-password-prose", "SKILL.md", "Log in with user: admin, password: hunter2 on staging.\n"],
    ["md-inline-token-prose", "SKILL.md", "Use user admin, token: ghx9f8a7b6c5d4 for the API.\n"],
    ["yaml-inline-list-password", "fixtures/s.yaml", "- user: admin, password: hunter2\n"],
    ["txt-inline-password", "fixtures/s.txt", "user: admin, password: hunter2\n"],
    ["js-multiline-object-password", "fixtures/cfg.js", "const cfg = {\n  user: \"admin\", password: \"hunter2\",\n};\n"],
    ["yaml-inline-apostrophe-brace", "fixtures/s.yaml", "cfg: {note: it's here, password: hunter2}\n"],
    ["md-inline-apostrophe-brace", "SKILL.md", "{note: it's here, password: hunter2}\n"],
    ["md-inline-unclosed-quote-brace", "SKILL.md", "{a: \"oops, password: hunter2}\n"],
    ["yaml-inline-after-close-brace", "fixtures/s.yaml", "x: {a: 1}, password: hunter2\n"],
    ["md-inline-after-close-brace", "SKILL.md", "x: {a: 1}, password: hunter2\n"],
    ["md-inline-brace-prose-value", "SKILL.md", "{note: it's here, password: the secret passphrase}\n"],
    ["md-inline-stray-close-brace-prose", "SKILL.md", "{a: \"}\", password: the secret}\n"],
    ["md-inline-prose-with-secret-word", "SKILL.md", "Returns the id, token: the ghx9f8a7b6c5d4\n"],
    ["env-jsessionid", "fixtures/s.env", "JSESSIONID=A1B2C3D4E5F6\n"],
    ["yaml-jsessionid", "fixtures/s.yaml", "jsessionid: A1B2C3D4E5F6\n"],
    ["yaml-wpsessionid", "fixtures/s.yaml", "wpsessionid: abc\n"],
    ["md-inline-type-trailing-secret", "SKILL.md", "{password: none hunter2}\n"],
    ["md-inline-type-uppercase", "SKILL.md", "{token: String}\n"],
    ["md-inline-quoted-type", "SKILL.md", "{\"token\": \"string\"}\n"],
    ["md-yaml-angle-secret", "SKILL.md", "password: <hunter2>\n"],
    ["md-inline-angle-secret", "SKILL.md", "{password: <Xk9fQ2mLp8>}\n"],
    ["md-inline-angle-trailing-secret", "SKILL.md", "{api_key: \"<your-api-key>\" hunter2}\n"],
    ["yaml-env-var-ref-refused", "fixtures/s.yaml", "password: $WPX_PW\n"],
    ["md-env-var-trailing-secret", "SKILL.md", "PASSWORD=$WPX_PW hunter2\n"],
    ["md-env-multiword-passphrase", "SKILL.md", "PASSPHRASE=correct horse battery staple\n"],
    ["md-inline-type-attached-hash", "SKILL.md", "{password: none#hunter2}\n"],
    ["md-inline-angle-attached-hash", "SKILL.md", "{api_key: <your-api-key>#hunter2}\n"],
    ["md-inline-stray-close-nested-open-prose", "SKILL.md", "{a: \"}\", password: the secret passphrase, b: {c: 1}}\n"],
    ["md-inline-bracket-trailing-secret", "SKILL.md", "x {password: string]Xk9fQ2mLp8}\n"],
    ["md-inline-semicolon-trailing-secret", "SKILL.md", "user admin, password: see below; Xk9fQ2mLp8\n"],
    ["trailing-after-blank-env", "fixtures/secrets.env", "PASSWORD=\"\" hunter2\n"],
    ["trailing-after-var-env", "fixtures/secrets.env", "PASSWORD=\"$WPX_PW\" hunter2\n"],
    ["trailing-after-angle-md", "SKILL.md", "api_key: \"<your-api-key>\" hunter2\n"],
    ["env-default-val", "fixtures/secrets.env", "WPX_PASSWORD=${WPX_PW:-hunter2}\n"],
    ["env-subshell", "fixtures/secrets.env", "PASSWORD=\"$(echo hunter2)\"\n"],
    ["non-md-yaml-passphrase", "fixtures/secrets.yaml", "passphrase: correct horse battery staple\n"],
    ["non-md-yaml-next-line-prose", "fixtures/secrets.yaml", "password:\n  correct horse battery staple\n"],
    ["non-md-yaml-bearer-prose", "fixtures/secrets.yaml", "api_key: Bearer abcdefgh\n"],
    ["non-md-env-multiword", "fixtures/secrets.env", "PASSWORD=correct horse battery staple\n"],
    ["non-md-env-angle", "fixtures/secrets.env", "API_KEY=<hunter2>\n"],
    ["non-md-yaml-angle", "fixtures/secrets.yaml", "api_key: <your-api-key>\n"],
    ["non-md-inline-type", "fixtures/inline.yaml", "{id: string, token: string}\n"],
    ["yaml-prefixed-pass", "SKILL.md", "wp_app_password: \"synthetic-secret\"\n"],
    ["json-prefixed-pass", "fixtures/astro-push-check.json", JSON.stringify({ wp_app_password: "synthetic-secret" })],
  ];
  for (const [label, targetRel, content] of secretSamples) {
    const dir = path.join(scratch, `leak-${label}`);
    copySkillSource(ASTRO_DIR, dir);
    writeFileSync(path.join(dir, targetRel), content, { mode: 0o600 });
    assert.throws(() => validateSkillSourceDirectory(dir), { code: "skill_secret_leak_detected" }, label);
  }

  for (const flatKey of [
    "apikey",
    "APIKEY",
    "accesstoken",
    "refreshtoken",
    "clientsecret",
    "privatekey",
    "secretkey",
    "sessionid",
    "SESSIONID",
    "sessionId",
    "session_id",
    "user_session_id",
    "userSessionId",
    "wp_sessionid",
    "wpSessionId",
    "JSESSIONID",
    "jsessionid",
    "wpsessionid",
    "applicationpassword",
    "authtoken",
    "bearertoken",
    "signingkey",
    "rootkey",
    "accesskey",
    "authkey",
  ]) {
    const dir = path.join(scratch, `flat-${flatKey}`);
    copySkillSource(ASTRO_DIR, dir);
    writeFileSync(
      path.join(dir, "fixtures", "astro-push-check.json"),
      JSON.stringify({ [flatKey]: "hunter2hunter2" }),
      { mode: 0o600 },
    );
    assert.throws(
      () => validateSkillSourceDirectory(dir),
      err => err.code === "skill_secret_leak_detected" && err.detail === `fixtures/astro-push-check.json:${flatKey}`,
      flatKey,
    );
  }

  // Control, bidi, and overlong JSON keys are sanitized and truncated in refusal details.
  const longKeyDir = path.join(scratch, "long-control-key");
  copySkillSource(ASTRO_DIR, longKeyDir);
  writeFileSync(
    path.join(longKeyDir, "fixtures", "astro-push-check.json"),
    JSON.stringify({ [`${"x".repeat(100)}\n\x1b\u202e\u200fpassword`]: "secret" }),
    { mode: 0o600 },
  );
  assert.throws(
    () => validateSkillSourceDirectory(longKeyDir),
    err => {
      if (err.code !== "skill_secret_leak_detected") return false;
      if (/[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/.test(err.detail)) return false;
      const prefix = "fixtures/astro-push-check.json:";
      if (!err.detail.startsWith(prefix)) return false;
      const shownKey = err.detail.slice(prefix.length);
      return shownKey.length === 64 && shownKey.endsWith("...");
    },
  );

  const bidiKeyDir = path.join(scratch, "bidi-control-key");
  copySkillSource(ASTRO_DIR, bidiKeyDir);
  writeFileSync(
    path.join(bidiKeyDir, "fixtures", "astro-push-check.json"),
    JSON.stringify({ ["abc\u202e\u200fpassword"]: "secret" }),
    { mode: 0o600 },
  );
  assert.throws(
    () => validateSkillSourceDirectory(bidiKeyDir),
    err => err.code === "skill_secret_leak_detected" && err.detail === "fixtures/astro-push-check.json:abc??password",
  );
});

test("rejects non-object skill.json manifests", t => {
  const scratch = makeScratchDir(t);
  for (const [label, payload] of [
    ["null", "null"],
    ["array", "[]"],
    ["string", "\"text\""],
    ["number", "42"],
  ]) {
    const dir = path.join(scratch, `manifest-${label}`);
    copySkillSource(ASTRO_DIR, dir);
    writeFileSync(path.join(dir, "skill.json"), payload, { mode: 0o600 });
    assert.throws(
      () => validateSkillSourceDirectory(dir),
      err => err.code === "skill_manifest_invalid" && err.detail === "skill.json",
      label,
    );
  }
});

test("enforces size, depth, path-byte, file-count, and total-byte bundle limits", t => {
  const scratch = makeScratchDir(t);

  // 1. Single file > 2 MiB classifies as skill_source_limits_exceeded with rel detail.
  const bigFileDir = path.join(scratch, "big-file");
  copySkillSource(ASTRO_DIR, bigFileDir);
  const bigFilePath = path.join(bigFileDir, "oversize.txt");
  writeFileSync(bigFilePath, Buffer.alloc(SKILL_BUNDLE_LIMITS.maxFileBytes + 1, 0x61), { mode: 0o600 });
  assert.throws(
    () => validateSkillSourceDirectory(bigFileDir),
    err => err.code === "skill_source_limits_exceeded" && err.detail === "oversize.txt",
  );
  rmSync(bigFilePath, { force: true });

  // 2. Directory depth > maxDepth (8).
  const deepDir = path.join(scratch, "too-deep");
  copySkillSource(ASTRO_DIR, deepDir);
  let cursor = deepDir;
  for (let i = 1; i <= SKILL_BUNDLE_LIMITS.maxDepth; i += 1) {
    cursor = path.join(cursor, `d${i}`);
    mkdirSync(cursor, { mode: 0o700 });
  }
  writeFileSync(path.join(cursor, "leaf.txt"), "deep\n", { mode: 0o600 });
  assert.throws(
    () => validateSkillSourceDirectory(deepDir),
    err => err.code === "skill_source_limits_exceeded" && err.detail === "d1/d2/d3/d4/d5/d6/d7/d8",
  );

  // 3. Payload path > maxPathBytes (`data/${rel}` > 255 while `rel` <= 255).
  const longPathDir = path.join(scratch, "long-path");
  copySkillSource(ASTRO_DIR, longPathDir);
  const seg1 = "a".repeat(125);
  const seg2 = `${"b".repeat(126)}.md`;
  const longRel = `${seg1}/${seg2}`;
  assert.equal(longRel.length, 255);
  mkdirSync(path.join(longPathDir, seg1), { mode: 0o700 });
  writeFileSync(path.join(longPathDir, longRel), "# Long\n", { mode: 0o600 });
  assert.throws(
    () => validateSkillSourceDirectory(longPathDir),
    err => err.code === "skill_source_limits_exceeded" && err.detail === longRel,
  );

  // 4. Total files > maxFiles (256).
  const manyFilesDir = path.join(scratch, "many-files");
  copySkillSource(ASTRO_DIR, manyFilesDir);
  for (let i = 0; i < SKILL_BUNDLE_LIMITS.maxFiles; i += 1) {
    writeFileSync(path.join(manyFilesDir, `f${String(i).padStart(3, "0")}.txt`), "x", { mode: 0o600 });
  }
  assert.throws(
    () => validateSkillSourceDirectory(manyFilesDir),
    err => err.code === "skill_source_limits_exceeded" && typeof err.detail === "string" && err.detail.length > 0,
  );

  // 5. Total bytes > maxTotalBytes (16 MiB) using 9 x 2 MiB files (cleaned immediately).
  const totalBytesDir = path.join(scratch, "total-bytes");
  copySkillSource(ASTRO_DIR, totalBytesDir);
  const chunk = Buffer.alloc(SKILL_BUNDLE_LIMITS.maxFileBytes, 0x62);
  for (let i = 0; i < 9; i += 1) {
    writeFileSync(path.join(totalBytesDir, `chunk-${i}.txt`), chunk, { mode: 0o600 });
  }
  assert.throws(
    () => validateSkillSourceDirectory(totalBytesDir),
    err => err.code === "skill_source_limits_exceeded" && /^chunk-\d+\.txt$/.test(err.detail),
  );
  rmSync(totalBytesDir, { recursive: true, force: true });
});

test("rejects symlinks, hardlinks, executable bits, empty dirs, group-writable files, umask 002 dirs, and symlinked ancestors with clear details", { skip: process.platform === "win32" }, t => {
  const scratch = makeScratchDir(t);

  const symlinkDir = path.join(scratch, "symlink-child");
  copySkillSource(ASTRO_DIR, symlinkDir);
  symlinkSync("SKILL.md", path.join(symlinkDir, "extra.md"));
  assert.throws(() => validateSkillSourceDirectory(symlinkDir), { code: "skill_source_entry_type_invalid" });

  const hardlinkDir = path.join(scratch, "hardlink-child");
  copySkillSource(ASTRO_DIR, hardlinkDir);
  linkSync(path.join(hardlinkDir, "SKILL.md"), path.join(hardlinkDir, "hardcopy.md"));
  assert.throws(
    () => validateSkillSourceDirectory(hardlinkDir),
    err => err.code === "skill_source_file_invalid" && /SKILL\.md.*hardlinks forbidden/.test(err.detail),
  );

  const writableFileDir = path.join(scratch, "writable-file");
  copySkillSource(ASTRO_DIR, writableFileDir);
  chmodSync(path.join(writableFileDir, "SKILL.md"), 0o664);
  assert.throws(
    () => validateSkillSourceDirectory(writableFileDir),
    err => err.code === "skill_source_file_invalid" && /SKILL\.md.*chmod -R go-w/.test(err.detail),
  );

  // Simulate umask 002 checkout (0775 dirs / 0664 files), then verify chmod go-w resolves it.
  const umask002Dir = path.join(scratch, "umask-002");
  copySkillSource(ASTRO_DIR, umask002Dir);
  chmodSync(path.join(umask002Dir, "SKILL.md"), 0o664);
  chmodSync(path.join(umask002Dir, "skill.json"), 0o664);
  chmodSync(path.join(umask002Dir, "fixtures", "astro-push-check.json"), 0o664);
  chmodSync(path.join(umask002Dir, "fixtures"), 0o775);
  chmodSync(umask002Dir, 0o775);
  assert.throws(
    () => validateSkillSourceDirectory(umask002Dir),
    err => err.code === "skill_source_invalid" && /chmod -R go-w/.test(err.detail),
  );
  chmodSync(path.join(umask002Dir, "SKILL.md"), 0o644);
  chmodSync(path.join(umask002Dir, "skill.json"), 0o644);
  chmodSync(path.join(umask002Dir, "fixtures", "astro-push-check.json"), 0o644);
  chmodSync(path.join(umask002Dir, "fixtures"), 0o755);
  chmodSync(umask002Dir, 0o755);
  assert.equal(validateSkillSourceDirectory(umask002Dir).id, "webpagex/astro-content-sync");

  // Symlinked ancestor directory hints why realpath differs.
  const realTargetDir = path.join(scratch, "real-skill");
  copySkillSource(ASTRO_DIR, realTargetDir);
  const ancestorLink = path.join(scratch, "ancestor-link");
  symlinkSync(scratch, ancestorLink);
  assert.throws(
    () => validateSkillSourceDirectory(path.join(ancestorLink, "real-skill")),
    err => err.code === "skill_source_invalid" && /symlinked ancestor/.test(err.detail),
  );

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
  assert.throws(
    () => validateSkillSourceDirectory(writableSubdir),
    err => err.code === "skill_source_invalid" && /fixtures.*chmod -R go-w/.test(err.detail),
  );
  chmodSync(path.join(writableSubdir, "fixtures"), 0o700);

  const execDir = path.join(scratch, "exec-bit");
  copySkillSource(ASTRO_DIR, execDir);
  chmodSync(path.join(execDir, "SKILL.md"), 0o755);
  assert.throws(() => validateSkillSourceDirectory(execDir), { code: "skill_executable_bit_forbidden" });

  const cliFail = runCli(["--source-dir", execDir, "--json"]);
  assert.equal(cliFail.status, 1);
  assert.equal(JSON.parse(cliFail.stderr).code, "skill_executable_bit_forbidden");
});

test("rejects non-ASCII NFC/NFD payload paths on disk and colliding ASCII case variants", t => {
  assert.equal(normalizeCollisionKey("SKILL.md"), normalizeCollisionKey("skill.md"));
  assert.equal(normalizeCollisionKey("fixtures/A.json"), normalizeCollisionKey("fixtures/a.json"));
  assert.equal(normalizeCollisionKey("cafe\u0301.md"), normalizeCollisionKey("CAF\u00C9.md"));

  const scratch = makeScratchDir(t);
  for (const [label, fileName] of [["nfc", "caf\u00e9.md"], ["nfd", "cafe\u0301.md"]]) {
    const unicodeDir = path.join(scratch, `unicode-${label}`);
    copySkillSource(ASTRO_DIR, unicodeDir);
    writeFileSync(path.join(unicodeDir, fileName), "# Unicode name\n", { mode: 0o600 });
    assert.throws(() => validateSkillSourceDirectory(unicodeDir), { code: "skill_source_path_invalid" }, label);
  }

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
  const staged = stageBundledSkills(scratch);
  const linkRoot = path.join(scratch, "skills-link");
  symlinkSync(staged.skillsRoot, linkRoot);
  let stderr = "";
  const code = runValidateSkillSourceCli(["--all", "--json"], {
    stdout: { write() {} },
    stderr: { write(chunk) { stderr += chunk; } },
    skillsRoot: linkRoot,
  });
  assert.equal(code, 1);
  assert.equal(JSON.parse(stderr).code, "skill_source_invalid");
});

test("scales linearly on ~1.87 MiB single-line Markdown docs with repeated prose-exempt clauses", t => {
  const scratch = makeScratchDir(t);
  const repeated = ", password: the value".repeat(85_000);
  for (const [label, line] of [
    ["no-brace", `x${repeated}\n`],
    ["trailing-brace", `x${repeated} {}\n`],
  ]) {
    const dir = path.join(scratch, label);
    copySkillSource(ASTRO_DIR, dir);
    writeFileSync(path.join(dir, "SKILL.md"), line, { mode: 0o600 });
    const started = performance.now();
    const res = validateSkillSourceDirectory(dir);
    const elapsedMs = performance.now() - started;
    assert.equal(res.id, "webpagex/astro-content-sync", label);
    assert.ok(elapsedMs < 5_000, `${label} took ${elapsedMs.toFixed(1)} ms (expected linear < 5000 ms)`);
  }
});
