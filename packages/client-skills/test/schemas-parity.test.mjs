import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";
import { satisfiesPcvRange, validateSkillManifest } from "../src/lib/wpx-contracts.mjs";

const PKG_ROOT = path.resolve(import.meta.dirname, "..");

function walkFiles(dir, relative = "", out = []) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const rel = relative ? `${relative}/${entry.name}` : entry.name;
    if (entry.isDirectory()) walkFiles(path.join(dir, entry.name), rel, out);
    else if (entry.isFile()) out.push(rel);
  }
  return out.sort();
}

test("UPSTREAM.json covers every vendored runtime file and every vendored schema without extras", () => {
  const lock = JSON.parse(readFileSync(path.join(PKG_ROOT, "UPSTREAM.json"), "utf8"));
  const vendoredPaths = lock.files.map(item => item.vendored).sort();

  const srcFiles = walkFiles(path.join(PKG_ROOT, "src"), "src")
    .filter(rel => rel !== "src/validate-skill-source.mjs");
  const schemaFiles = walkFiles(path.join(PKG_ROOT, "schemas"), "schemas");
  assert.deepEqual(vendoredPaths, [...schemaFiles, ...srcFiles].sort());

  for (const schemaRel of schemaFiles) {
    const parsed = JSON.parse(readFileSync(path.join(PKG_ROOT, schemaRel), "utf8"));
    assert.equal(typeof parsed, "object");
    assert.notEqual(parsed, null);
  }
});

test("runtime modules import only node: built-ins and relative ./ paths (zero npm deps or core imports)", () => {
  const jsFiles = walkFiles(path.join(PKG_ROOT, "src"), "src");
  assert.equal(jsFiles.length, 4);
  for (const rel of jsFiles) {
    const code = readFileSync(path.join(PKG_ROOT, rel), "utf8");
    const specifiers = [
      ...[...code.matchAll(/\bfrom\s+["']([^"']+)["']/g)].map(m => m[1]),
      ...[...code.matchAll(/^\s*import\s+["']([^"']+)["']/gm)].map(m => m[1]),
      ...[...code.matchAll(/\bimport\s*\(\s*["']([^"']+)["']\s*\)/g)].map(m => m[1]),
    ];
    for (const specifier of specifiers) {
      assert.equal(
        specifier.startsWith("node:") || specifier.startsWith("./") || specifier.startsWith("../"),
        true,
        `${rel} imports disallowed external/core specifier: ${specifier}`,
      );
      assert.equal(specifier.includes("apps/webpagex"), false, `${rel} references apps/webpagex`);
      assert.equal(specifier.includes("control-plane"), false, `${rel} references control-plane`);
    }
  }
});

test("reference Skills conform strictly to closed schema rules and pinned pcv.v1 constants", () => {
  const pcv = JSON.parse(readFileSync(path.join(PKG_ROOT, "schemas", "pcv.v1.json"), "utf8"));
  assert.equal(pcv.pcv, "1.0.0");

  const skillsDir = path.join(PKG_ROOT, "skills");
  const skillNames = readdirSync(skillsDir).sort();
  assert.deepEqual(skillNames, ["astro-content-sync", "editorial-publish-workflow"]);

  for (const name of skillNames) {
    const manifest = JSON.parse(readFileSync(path.join(skillsDir, name, "skill.json"), "utf8"));
    assert.equal(validateSkillManifest(manifest), null, name);
    assert.equal(satisfiesPcvRange(pcv.pcv, manifest.compatibility.pcvRange), true, name);
    assert.equal(manifest.compatibility.mcpProfile, pcv.mcpProfile, name);
    assert.equal(manifest.compatibility.bundleFormat, pcv.skillBundleFormat, name);
    assert.equal(manifest.compatibility.signatureProfile, pcv.signatureProfile, name);
  }

  // Negative checks for closed validateSkillManifest boundaries.
  const base = JSON.parse(readFileSync(path.join(skillsDir, "astro-content-sync", "skill.json"), "utf8"));
  assert.equal(validateSkillManifest({ ...base, extra: true }), "skill_manifest_invalid");
  assert.equal(validateSkillManifest({ ...base, instructions: "skill.json" }), "skill_manifest_invalid");
  assert.equal(validateSkillManifest({ ...base, regressionFixtures: ["SKILL.md"] }), "skill_manifest_invalid");
});
