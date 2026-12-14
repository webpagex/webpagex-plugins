// Tests for wpx-bagit-verify. Every case starts from test/fixtures/rich-sample,
// a bag that WebpageX core's export writer produced, changes one thing, and
// says which refusal the verifier must give. A case can then leave the bag's
// checksums as they are, recompute only the tag manifest, or recompute every
// checksum the way someone holding the whole bag could. The last kind shows
// what the outer BagIt checksums cannot prove and the inner checks must.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
  cpSync,
  existsSync,
  linkSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";

import { treeDigest } from "../../../scripts/lib/tree-digest.mjs";
import { canonicalJson, verifySiteBagDirectory } from "../src/verify-site-bag.mjs";

const PACKAGE_DIR = path.resolve(import.meta.dirname, "..");
const CLI = path.join(PACKAGE_DIR, "src/verify-site-bag.mjs");
const SAMPLE = path.join(PACKAGE_DIR, "test/fixtures/rich-sample");
const TAG_FILES = ["bag-info.txt", "bagit.txt", "manifest-sha512.txt", "webpagex-export.json"];

const sample = JSON.parse(readFileSync(path.join(SAMPLE, "webpagex-export.json"), "utf8"));
const SAMPLE_REPORT = verifySiteBagDirectory(SAMPLE);

// ---------------------------------------------------------------------------
// Working on copies of the sample bag

const hex512 = bytes => createHash("sha512").update(bytes).digest("hex");
const byCodePoint = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

function checksumLines(dir, relativePaths) {
  return [...relativePaths].sort(byCodePoint).map(rel => `${hex512(readFileSync(path.join(dir, rel)))}  ${rel}\n`).join("");
}

/** Recomputes tagmanifest-sha512.txt over the four tag files as they now are. */
function retag(dir) {
  writeFileSync(path.join(dir, "tagmanifest-sha512.txt"), checksumLines(dir, TAG_FILES));
}

/** Recomputes every checksum in the bag: payload manifest, bag-info.txt and tag manifest. */
function reseal(dir) {
  const payload = readdirSync(path.join(dir, "data"), { recursive: true })
    .map(rel => `data/${rel.split(path.sep).join("/")}`)
    .filter(rel => statSync(path.join(dir, rel)).isFile());
  const octets = payload.reduce((total, rel) => total + statSync(path.join(dir, rel)).size, 0);
  const manifest = JSON.parse(readFileSync(path.join(dir, "webpagex-export.json"), "utf8"));
  writeFileSync(path.join(dir, "manifest-sha512.txt"), checksumLines(dir, payload));
  writeFileSync(
    path.join(dir, "bag-info.txt"),
    [`Bagging-Date: ${manifest.createdAt.slice(0, 10)}`, `External-Identifier: ${manifest.exportId}`, `Payload-Oxum: ${octets}.${payload.length}`, ""].join("\n"),
  );
  retag(dir);
}

function editText(dir, rel, change) {
  const file = path.join(dir, rel);
  const before = readFileSync(file, "utf8");
  const after = change(before);
  assert.notEqual(after, before, `${rel} did not change`);
  writeFileSync(file, after);
}

function editManifest(dir, change) {
  const file = path.join(dir, "webpagex-export.json");
  const manifest = JSON.parse(readFileSync(file, "utf8"));
  change(manifest);
  writeFileSync(file, `${canonicalJson(manifest)}\n`);
}

function readRows(dir, rel) {
  const text = readFileSync(path.join(dir, rel), "utf8");
  return text === "" ? [] : text.trimEnd().split("\n").map(line => JSON.parse(line));
}

/** Rewrites a JSON Lines file; `change` gets and returns the parsed rows. */
function editRows(dir, rel, change) {
  writeFileSync(path.join(dir, rel), change(readRows(dir, rel)).map(row => `${canonicalJson(row)}\n`).join(""));
}

function setRecordCount(dir, name, records) {
  editManifest(dir, manifest => {
    manifest.recordSets = manifest.recordSets.map(set => (set.name === name ? { name, records } : set));
  });
}

const isRedacted = revision => revision.public_content.includes("wpx.redacted-tombstone.v1");

/** Runs `use` with a private scratch directory and a function that copies the sample bag into it. */
function inScratch(use) {
  const scratch = realpathSync(mkdtempSync(path.join(tmpdir(), "wpx-bagit-verify-")));
  chmodSync(scratch, 0o700);
  try {
    return use(label => {
      const copy = path.join(scratch, label);
      cpSync(SAMPLE, copy, { recursive: true });
      return copy;
    }, scratch);
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

function refusal(dir) {
  try {
    verifySiteBagDirectory(dir);
  } catch (error) {
    return error;
  }
  return null;
}

function cli(entry, args) {
  try {
    return { status: 0, out: execFileSync(process.execPath, [entry, ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }), err: "" };
  } catch (error) {
    return { status: error.status ?? -1, out: error.stdout ?? "", err: error.stderr ?? "" };
  }
}

// ---------------------------------------------------------------------------
// What the verifier accepts

test("the verifier loads only node: modules, so it runs with nothing installed", () => {
  const source = readFileSync(CLI, "utf8");
  const specifiers = [
    /\bfrom\s+["']([^"']+)["']/g,
    /\bimport\s+["']([^"']+)["']/g,
    /\bimport\s*\(\s*["']([^"']+)["']/g,
    /\brequire\s*\(\s*["']([^"']+)["']/g,
  ].flatMap(pattern => [...source.matchAll(pattern)].map(match => match[1]));
  assert.notEqual(specifiers.length, 0);
  assert.deepEqual(specifiers.filter(specifier => !specifier.startsWith("node:")), []);
});

test("the sample bag verifies, with its Media, revisions and redactions counted", () => {
  assert.equal(SAMPLE_REPORT.ok, true);
  assert.equal(SAMPLE_REPORT.siteId, sample.siteId);
  assert.equal(SAMPLE_REPORT.exportId, sample.exportId);
  assert.equal(SAMPLE_REPORT.mediaVerified, sample.media.items);
  assert.equal(SAMPLE_REPORT.revisionsVerified, 2);
  assert.equal(SAMPLE_REPORT.redactedRevisionsVerified, 1);
  assert.equal(SAMPLE_REPORT.redactedAuditSnapshotsVerified, 1);
  assert.equal(SAMPLE_REPORT.syncMarkerVerified, false);
});

test("resealing an unchanged copy reproduces the sample's checksums, so each case below changes only what it says", () => {
  inScratch(copyOf => {
    const copy = copyOf("resealed");
    reseal(copy);
    for (const rel of [...TAG_FILES, "tagmanifest-sha512.txt"]) {
      assert.equal(readFileSync(path.join(copy, rel), "utf8"), readFileSync(path.join(SAMPLE, rel), "utf8"), rel);
    }
    assert.equal(verifySiteBagDirectory(copy).ok, true);
  });
});

function syncMarker(overrides = {}) {
  return {
    schema: "wpx.bagit-sync-complete.v1",
    exportId: sample.exportId,
    siteId: sample.siteId,
    bagFormatVersion: SAMPLE_REPORT.formatVersion,
    exportCreatedAt: sample.createdAt,
    manifestSha512: SAMPLE_REPORT.manifestSha512,
    fileCount: SAMPLE_REPORT.totalFiles,
    totalBytes: SAMPLE_REPORT.totalBytes,
    ...overrides,
  };
}

test("a sync-complete.json marker that describes the bag is accepted", () => {
  inScratch(copyOf => {
    const copy = copyOf("marker");
    writeFileSync(path.join(copy, "sync-complete.json"), `${canonicalJson(syncMarker())}\n`);
    assert.equal(verifySiteBagDirectory(copy).syncMarkerVerified, true);
  });
});

// ---------------------------------------------------------------------------
// What the verifier refuses. `then` says what happens to the checksums after
// the change: "keep" leaves them, "retag" recomputes the tag manifest only,
// "reseal" recomputes all of them.

const forgeSiteTitle = dir => editText(dir, "data/site.json", text => text.replace("Rich Sample Site", "Forged Site"));
const writeMarker = overrides => dir => writeFileSync(path.join(dir, "sync-complete.json"), `${canonicalJson(syncMarker(overrides))}\n`);
const editPlainRevisions = change => dir => editRows(dir, "data/records/revisions.jsonl", rows => rows.map(row => (isRedacted(row) ? row : change(row))));
const editAuditSnapshot = change => dir => editRows(dir, "data/records/audit_records.jsonl", rows => rows.map(row => ({
  ...row, input_snapshot: canonicalJson(change(JSON.parse(row.input_snapshot))),
})));

const REFUSALS = [
  // Outer BagIt checksums and bag declarations
  { name: "a payload file edited, checksums kept", then: "keep", code: "site_export_checksum_mismatch", detail: /data\/site\.json/,
    change: forgeSiteTitle },
  { name: "a payload file and its manifest line edited, tag manifest kept", then: "keep", code: "site_export_checksum_mismatch", detail: /manifest-sha512\.txt checksum/,
    change: dir => {
      forgeSiteTitle(dir);
      editText(dir, "manifest-sha512.txt", text => text.replace(/^[0-9a-f]+(?= {2}data\/site\.json$)/m, hex512(readFileSync(path.join(dir, "data/site.json")))));
    } },
  { name: "webpagex-export.json edited, tag manifest kept", then: "keep", code: "site_export_checksum_mismatch", detail: /webpagex-export\.json checksum/,
    change: dir => editText(dir, "webpagex-export.json", text => text.replace("0.1.0-test", "9.9.9-test")) },
  { name: "bagit.txt edited, tag manifest kept", then: "keep", code: "site_export_checksum_mismatch", detail: /bagit\.txt checksum/,
    change: dir => editText(dir, "bagit.txt", text => `${text}Extra-Line: x\n`) },
  { name: "bag-info.txt edited, tag manifest kept", then: "keep", code: "site_export_checksum_mismatch", detail: /bag-info\.txt checksum/,
    change: dir => editText(dir, "bag-info.txt", text => text.replace(/Bagging-Date: \S+/, "Bagging-Date: 1999-01-01")) },
  { name: "bagit.txt declaring another BagIt version", then: "retag", code: "site_export_manifest_invalid", detail: /bagit\.txt declaration/,
    change: dir => editText(dir, "bagit.txt", text => text.replace("BagIt-Version: 1.0", "BagIt-Version: 0.97")) },
  { name: "bag-info.txt with a Payload-Oxum one byte off", then: "retag", code: "site_export_manifest_invalid", detail: /bag-info\.txt/,
    change: dir => editText(dir, "bag-info.txt", text => text.replace(/Payload-Oxum: (\d+)/, (_, octets) => `Payload-Oxum: ${Number(octets) - 1}`)) },
  { name: "bag-info.txt naming another export", then: "retag", code: "site_export_manifest_invalid", detail: /bag-info\.txt/,
    change: dir => editText(dir, "bag-info.txt", text => text.replace(sample.exportId, sample.siteId)) },
  { name: "bag-info.txt with another Bagging-Date", then: "retag", code: "site_export_manifest_invalid", detail: /bag-info\.txt/,
    change: dir => editText(dir, "bag-info.txt", text => text.replace(/Bagging-Date: \S+/, "Bagging-Date: 1999-01-01")) },
  { name: "a tag manifest that lists one file too many", then: "keep", code: "site_export_layout_invalid", detail: /tagmanifest/,
    change: dir => editText(dir, "tagmanifest-sha512.txt", text => `${text}${"a".repeat(128)}  zz-forged.txt\n`) },
  { name: "an unknown format version", then: "reseal", code: "site_export_manifest_invalid", detail: /structural/,
    change: dir => editManifest(dir, manifest => { manifest.formatVersion = 3; }) },

  // Layout
  { name: "an extra payload file outside the records", then: "reseal", code: "site_export_layout_invalid", detail: /^unexpected file in bag: data\/readme\.txt$/,
    change: dir => writeFileSync(path.join(dir, "data/readme.txt"), "not part of an export\n") },
  { name: "a records file the manifest does not list", then: "reseal", code: "site_export_layout_invalid", detail: /unlisted recordSet file/,
    change: dir => writeFileSync(path.join(dir, "data/records/notes.jsonl"), "") },
  { name: "a listed record set whose file is gone", then: "reseal", code: "site_export_layout_invalid", detail: /missing recordSet file data\/records\/terms\.jsonl/,
    change: dir => rmSync(path.join(dir, "data/records/terms.jsonl")) },
  { name: "a real file renamed to differ only in case", then: "keep", code: "site_export_layout_invalid", detail: /^unexpected file in bag: data\/Site\.json$/,
    change: dir => renameSync(path.join(dir, "data/site.json"), path.join(dir, "data/Site.json")) },
  { name: "a symbolic link in the payload", then: "keep", code: "site_export_entry_unsafe", detail: /symbolic link/,
    change: dir => symlinkSync(path.join(dir, "data/site.json"), path.join(dir, "data/alias.json")) },
  { name: "a payload file with a second hard link", then: "keep", code: "site_export_entry_unsafe", detail: /multiple hardlinks/,
    change: dir => linkSync(path.join(dir, "data/site.json"), path.join(dir, "..", `${path.basename(dir)}-second-link.json`)) },

  // Inventory: the record sets must be exactly core's, in core's order
  { name: "the first record set left out", then: "reseal", code: "site_export_inventory_mismatch", detail: /recordSets\[0\] is /,
    change: dir => {
      rmSync(path.join(dir, `data/records/${sample.recordSets[0].name}.jsonl`));
      editManifest(dir, manifest => { manifest.recordSets = manifest.recordSets.slice(1); });
    } },
  { name: "the last record set left out", then: "reseal", code: "site_export_inventory_mismatch", detail: /recordSets lists/,
    change: dir => {
      rmSync(path.join(dir, `data/records/${sample.recordSets.at(-1).name}.jsonl`));
      editManifest(dir, manifest => { manifest.recordSets = manifest.recordSets.slice(0, -1); });
    } },
  { name: "a record set core does not know", then: "reseal", code: "site_export_inventory_mismatch", detail: /no further record set/,
    change: dir => {
      writeFileSync(path.join(dir, "data/records/extra_side_table.jsonl"), "");
      editManifest(dir, manifest => { manifest.recordSets.push({ name: "extra_side_table", records: 0 }); });
    } },
  { name: "the first two record sets swapped", then: "reseal", code: "site_export_inventory_mismatch", detail: /recordSets\[0\] is /,
    change: dir => editManifest(dir, manifest => {
      const [first, second, ...rest] = manifest.recordSets;
      manifest.recordSets = [second, first, ...rest];
    }) },
  { name: "a record set entry with a field beyond name and records", then: "reseal", code: "site_export_manifest_invalid", detail: /invalid recordSets entry/,
    change: dir => editManifest(dir, manifest => { manifest.recordSets[3] = { ...manifest.recordSets[3], comment: "x" }; }) },
  { name: "a record set listed twice", then: "reseal", code: "site_export_manifest_invalid", detail: /duplicate recordSet/,
    change: dir => editManifest(dir, manifest => { manifest.recordSets[1] = { ...manifest.recordSets[0] }; }) },
  { name: "a record set with a negative count", then: "reseal", code: "site_export_manifest_invalid", detail: /invalid recordSets entry/,
    change: dir => editManifest(dir, manifest => { manifest.recordSets[2] = { ...manifest.recordSets[2], records: -1 }; }) },
  { name: "an older inventory version", then: "reseal", code: "site_export_inventory_unsupported", detail: /^exclusionsVersion \d+ is not inventory version \d+$/,
    change: dir => editManifest(dir, manifest => { manifest.exclusionsVersion -= 1; }) },
  { name: "a newer inventory version", then: "reseal", code: "site_export_inventory_unsupported", detail: /^exclusionsVersion \d+ is not inventory version \d+$/,
    change: dir => editManifest(dir, manifest => { manifest.exclusionsVersion += 1; }) },
  { name: "no inventory version", then: "reseal", code: "site_export_inventory_unsupported", detail: /missing/,
    change: dir => editManifest(dir, manifest => { delete manifest.exclusionsVersion; }) },
  { name: "an excluded table present as a file", then: "reseal", code: "site_export_excluded_table",
    change: dir => writeFileSync(path.join(dir, "data/records/support_access_grants.jsonl"), "") },
  { name: "an excluded table named only in the manifest", then: "reseal", code: "site_export_excluded_table", detail: /listed in manifest/,
    change: dir => editManifest(dir, manifest => { manifest.recordSets.push({ name: "support_access_grants", records: 0 }); }) },

  // Row counts
  { name: "a record set count that disagrees with its file", then: "reseal", code: "site_export_count_mismatch", detail: /posts\.jsonl/,
    change: dir => setRecordCount(dir, "posts", 0) },
  { name: "a users count that disagrees with users.jsonl", then: "reseal", code: "site_export_count_mismatch", detail: /users/,
    change: dir => editManifest(dir, manifest => { manifest.users = { records: 0 }; }) },

  // Inner digests: caught even when every outer checksum is recomputed
  { name: "Media bytes changed", then: "reseal", code: "site_export_media_mismatch",
    change: dir => {
      const bytesDir = path.join(dir, "data/media/bytes");
      const file = path.join(bytesDir, readdirSync(bytesDir)[0]);
      const bytes = readFileSync(file);
      bytes[0] ^= 0x01;
      writeFileSync(file, bytes);
    } },
  { name: "a revision's public content changed", then: "reseal", code: "site_export_digest_mismatch",
    change: editPlainRevisions(row => ({ ...row, public_content: canonicalJson({ ...JSON.parse(row.public_content), slug: "forged-slug" }) })) },
  { name: "a revision's evidence changed", then: "reseal", code: "site_export_digest_mismatch",
    change: editPlainRevisions(row => ({ ...row, evidence: canonicalJson({ ...JSON.parse(row.evidence), claims: [{ text: "forged" }] }) })) },

  // Redaction provenance, in both directions
  { name: "a redacted revision whose redaction record is gone", then: "reseal", code: "site_export_redaction_invalid", detail: /lacks matching redaction_records provenance/,
    change: dir => {
      editRows(dir, "data/records/redaction_records.jsonl", () => []);
      setRecordCount(dir, "redaction_records", 0);
    } },
  { name: "an extra redaction record for a revision that was not redacted", then: "reseal", code: "site_export_redaction_invalid", detail: /without tombstone/,
    change: dir => {
      const plain = readRows(dir, "data/records/revisions.jsonl").find(row => !isRedacted(row));
      editRows(dir, "data/records/redaction_records.jsonl", rows => [...rows, {
        ...rows[0],
        redaction_record_id: rows[0].redaction_record_id.replace(/\d{3}$/, "702"),
        revision_id: plain.revision_id,
        subject_id: plain.revision_id,
      }]);
      setRecordCount(dir, "redaction_records", 2);
    } },
  { name: "a redacted audit snapshot with a key outside its schema", then: "reseal", code: "site_export_redaction_invalid", detail: /audit snapshot keys/,
    change: editAuditSnapshot(snapshot => ({ ...snapshot, restoredValue: "x" })) },
  { name: "a redacted audit snapshot naming a redaction record the bag lacks", then: "reseal", code: "site_export_redaction_invalid", detail: /lacks redaction_records provenance/,
    change: editAuditSnapshot(snapshot => ({ ...snapshot, redactionRecordId: sample.exportId.replace(/\d{3}$/, "777") })) },

  // sync-complete.json must describe this bag exactly
  { name: "a sync marker with another manifest digest", then: "keep", code: "site_export_sync_marker_invalid", detail: /^sync-complete\.json disagrees with BagIt archive$/,
    change: writeMarker({ manifestSha512: "b".repeat(128) }) },
  { name: "a sync marker with one file too many", then: "keep", code: "site_export_sync_marker_invalid", detail: /^sync-complete\.json disagrees with BagIt archive$/,
    change: writeMarker({ fileCount: SAMPLE_REPORT.totalFiles + 1 }) },
  { name: "a sync marker with an unknown key", then: "keep", code: "site_export_sync_marker_invalid", detail: /^sync-complete\.json disagrees with BagIt archive$/,
    change: writeMarker({ uploader: "x" }) },
];

for (const refused of REFUSALS) {
  test(`refused: ${refused.name}`, () => {
    inScratch(copyOf => {
      const copy = copyOf("case");
      refused.change(copy);
      if (refused.then === "retag") retag(copy);
      else if (refused.then === "reseal") reseal(copy);
      else assert.equal(refused.then, "keep");
      const error = refusal(copy);
      assert.ok(error, "the verifier accepted the changed bag");
      assert.equal(error.code, refused.code, error.message);
      if (refused.detail) assert.match(error.detail ?? "", refused.detail);
    });
  });
}

// A second file whose name differs from a real one only in case can exist
// only where names are case-sensitive: on a case-insensitive file system
// (the default on macOS and Windows) writing data/Site.json would overwrite
// data/site.json, so this case is skipped there; the renamed-file case above
// covers the same refusal everywhere.
test("refused: a second file whose name differs from a real one only in case", t => {
  inScratch((copyOf, scratch) => {
    writeFileSync(path.join(scratch, "probe"), "");
    if (existsSync(path.join(scratch, "PROBE"))) {
      t.skip("the scratch file system ignores case in names");
      return;
    }
    const copy = copyOf("case");
    writeFileSync(path.join(copy, "data/Site.json"), "{}\n");
    const error = refusal(copy);
    assert.ok(error, "the verifier accepted the changed bag");
    assert.equal(error.code, "site_export_layout_invalid", error.message);
    assert.match(error.detail ?? "", /^unexpected file in bag: data\/Site\.json$/);
  });
});

// ---------------------------------------------------------------------------
// Command line

test("the command line exits 0 for a good bag, 1 for a bad one and 2 for bad arguments, with --json output", () => {
  const good = cli(CLI, ["--bag-dir", SAMPLE, "--json"]);
  assert.equal(good.status, 0);
  assert.equal(JSON.parse(good.out).ok, true);
  inScratch(copyOf => {
    const copy = copyOf("cli");
    forgeSiteTitle(copy);
    const bad = cli(CLI, ["--bag-dir", copy, "--json"]);
    assert.equal(bad.status, 1);
    const printed = JSON.parse(bad.out);
    assert.equal(printed.ok, false);
    assert.equal(printed.code, "site_export_checksum_mismatch");
  });
  assert.equal(cli(CLI, []).status, 2);
  assert.equal(cli(CLI, ["--unknown"]).status, 2);
});

test("the command line takes --bag-dir=<path>, prints help and plain-text results, and exits 2 on a missing value", () => {
  assert.equal(JSON.parse(cli(CLI, [`--bag-dir=${SAMPLE}`, "--json"]).out).ok, true);
  for (const flag of ["--help", "-h"]) {
    const help = cli(CLI, [flag]);
    assert.equal(help.status, 0);
    assert.match(help.out, /^Usage: verify-site-bag\.mjs --bag-dir <path> \[--json\]$/m);
  }
  const missing = cli(CLI, ["--bag-dir"]);
  assert.equal(missing.status, 2);
  assert.match(missing.err, /missing value for --bag-dir/);
  assert.equal(cli(CLI, ["--bag-dir="]).status, 2);
  const good = cli(CLI, ["--bag-dir", SAMPLE]);
  assert.equal(good.status, 0);
  assert.equal(good.out, `BAGIT_VERIFY_OK site=${sample.siteId} export=${sample.exportId} files=${SAMPLE_REPORT.totalFiles} media=${SAMPLE_REPORT.mediaVerified} revisions=${SAMPLE_REPORT.revisionsVerified} redacted=${SAMPLE_REPORT.redactedRevisionsVerified} syncMarker=false\n`);
  inScratch(copyOf => {
    const copy = copyOf("plain");
    forgeSiteTitle(copy);
    const bad = cli(CLI, ["--bag-dir", copy]);
    assert.equal(bad.status, 1);
    assert.equal(bad.out, "");
    assert.match(bad.err, /^BAGIT_VERIFY_FAILED code=site_export_checksum_mismatch detail=.*data\/site\.json/m);
  });
});

test("the command line also runs from a symlinked bin entry", () => {
  inScratch((_copyOf, scratch) => {
    const bin = path.join(scratch, "wpx-bagit-verify");
    symlinkSync(CLI, bin);
    const good = cli(bin, ["--bag-dir", SAMPLE, "--json"]);
    assert.equal(good.status, 0);
    assert.equal(JSON.parse(good.out).ok, true);
    const missing = cli(bin, ["--bag-dir", path.join(scratch, "absent"), "--json"]);
    assert.equal(missing.status, 1);
    assert.equal(JSON.parse(missing.out).code, "site_export_root_invalid");
  });
});

// ---------------------------------------------------------------------------
// Provenance of the vendored copy

test("the vendored verifier and the sample bag match the digests in UPSTREAM.json", () => {
  const lock = JSON.parse(readFileSync(path.join(PACKAGE_DIR, "UPSTREAM.json"), "utf8"));
  for (const file of lock.files) {
    const digest = createHash("sha256").update(readFileSync(path.join(PACKAGE_DIR, file.vendored))).digest("hex");
    assert.equal(digest, file.sha256, file.vendored);
  }
  for (const fixture of lock.fixtures) {
    assert.equal(treeDigest(path.join(PACKAGE_DIR, fixture.directory)), fixture.sha256, fixture.directory);
  }
});
