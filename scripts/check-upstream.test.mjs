// Tests check-upstream.mjs against a throwaway repository with one demo
// package, so they need no core checkout and stay independent of the real
// packages' locks.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, mkdirSync, mkdtempSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";

import { treeDigest } from "./lib/tree-digest.mjs";

const SCRIPTS = import.meta.dirname;
const sha256 = text => createHash("sha256").update(text).digest("hex");

const VENDORED = "export const answer = 42;\n";
const FIXTURE = { "bag.txt": "fixture\n", "data/one.txt": "one\n" };
// The generator copies core's fixture-source directory, as a real one would
// regenerate a fixture from core's code.
const GENERATOR = `import { cpSync } from "node:fs";
import path from "node:path";
cpSync(path.join(process.argv[2], "fixture-source"), process.argv[3], { recursive: true });
`;

function writeTree(dir, files) {
  for (const [relative, text] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(dir, relative)), { recursive: true });
    writeFileSync(path.join(dir, relative), text);
  }
}

/** Runs git in `dir` with a fixed identity and no user or system configuration. */
function git(dir, args) {
  return execFileSync("git", ["-C", dir, "-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", ...args], {
    encoding: "utf8",
    env: { ...process.env, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null" },
  }).trim();
}

function writeLock(demo, lock) {
  writeFileSync(path.join(demo, "UPSTREAM.json"), JSON.stringify(lock));
}

function scratchRepository() {
  const root = mkdtempSync(path.join(tmpdir(), "wpx-check-upstream-test-"));
  cpSync(path.join(SCRIPTS, "check-upstream.mjs"), path.join(root, "scripts/check-upstream.mjs"));
  cpSync(path.join(SCRIPTS, "lib"), path.join(root, "scripts/lib"), { recursive: true });
  // Core is a git checkout whose one commit holds the vendored file.
  const core = path.join(root, "core");
  writeTree(core, { "lib/answer.mjs": VENDORED });
  writeTree(path.join(core, "fixture-source"), FIXTURE);
  git(core, ["init", "-q"]);
  git(core, ["add", "-A"]);
  git(core, ["commit", "-q", "-m", "core"]);
  const commit = git(core, ["rev-parse", "HEAD"]);
  const demo = path.join(root, "packages/demo");
  writeTree(demo, { "src/answer.mjs": VENDORED, "scripts/generate.mjs": GENERATOR });
  writeTree(path.join(demo, "test/fixture"), FIXTURE);
  const lock = {
    repository: "webpagex/webpagex",
    commit,
    files: [{ upstream: "lib/answer.mjs", vendored: "src/answer.mjs", sha256: sha256(VENDORED) }],
    fixtures: [{ directory: "test/fixture", generator: "scripts/generate.mjs", sha256: treeDigest(path.join(demo, "test/fixture")) }],
  };
  writeLock(demo, lock);
  // A package without UPSTREAM.json is skipped.
  writeTree(path.join(root, "packages/plain"), { "index.mjs": "export {};\n" });
  return { root, demo, core, commit, lock };
}

function run(root, args, env = process.env) {
  try {
    const stdout = execFileSync(process.execPath, [path.join(root, "scripts/check-upstream.mjs"), ...args], {
      encoding: "utf8",
      env,
      stdio: ["ignore", "pipe", "pipe"],
    });
    return { status: 0, stdout, stderr: "" };
  } catch (error) {
    return { status: error.status ?? -1, stdout: error.stdout ?? "", stderr: error.stderr ?? "" };
  }
}

function withRepository(body) {
  const repository = scratchRepository();
  try {
    body(repository);
  } finally {
    rmSync(repository.root, { recursive: true, force: true });
  }
}

test("check-upstream passes when the vendored files and fixtures match, with and without core", () => {
  withRepository(({ root, core }) => {
    assert.deepEqual(run(root, []), { status: 0, stdout: "UPSTREAM_OK files=1 fixtures=1\n", stderr: "" });
    assert.deepEqual(run(root, ["--core", core]), { status: 0, stdout: "UPSTREAM_OK files=1 fixtures=1 core=checked\n", stderr: "" });
    assert.equal(run(root, [`--core=${core}`]).status, 0);
  });
});

test("check-upstream reports an edited or missing vendored file and an edited fixture", () => {
  withRepository(({ root, demo }) => {
    writeFileSync(path.join(demo, "src/answer.mjs"), "export const answer = 43;\n");
    writeFileSync(path.join(demo, "test/fixture/data/one.txt"), "edited\n");
    const result = run(root, []);
    assert.equal(result.status, 1);
    assert.equal(
      result.stderr,
      "UPSTREAM_DRIFT demo/src/answer.mjs: differs from the sha-256 in UPSTREAM.json\n"
        + "UPSTREAM_DRIFT demo/test/fixture: differs from the sha-256 in UPSTREAM.json\n",
    );
    rmSync(path.join(demo, "src/answer.mjs"));
    assert.match(run(root, []).stderr, /^UPSTREAM_DRIFT demo\/src\/answer\.mjs: missing$/m);
  });
});

test("check-upstream reports a core file that changed or went missing, and a fixture core no longer produces", () => {
  withRepository(({ root, core, commit }) => {
    writeFileSync(path.join(core, "lib/answer.mjs"), "export const answer = 43;\n");
    writeFileSync(path.join(core, "fixture-source/data/one.txt"), "changed in core\n");
    const changed = run(root, ["--core", core]);
    assert.equal(changed.status, 1);
    assert.equal(
      changed.stderr,
      `UPSTREAM_DRIFT demo/src/answer.mjs: core's lib/answer.mjs has changed since ${commit.slice(0, 12)}\n`
        + "UPSTREAM_DRIFT demo/test/fixture: core's writer no longer produces this fixture\n",
    );
    rmSync(path.join(core, "lib/answer.mjs"));
    rmSync(path.join(core, "fixture-source"), { recursive: true });
    const missing = run(root, ["--core", core]);
    assert.equal(missing.status, 1);
    assert.match(missing.stderr, /^UPSTREAM_DRIFT demo\/src\/answer\.mjs: lib\/answer\.mjs is missing in the core checkout$/m);
    assert.match(missing.stderr, /^UPSTREAM_DRIFT demo\/test\/fixture: regenerating from core failed: /m);
  });
});

test("check-upstream exits 2 on a usage error", () => {
  withRepository(({ root }) => {
    for (const args of [["--bogus"], ["--core"], ["--core", "--other"], ["--core="], ["--core", path.join(root, "no-such-core")]]) {
      const result = run(root, args);
      assert.equal(result.status, 2, `${args.join(" ")} exits 2`);
      assert.match(result.stderr, /Usage: node scripts\/check-upstream\.mjs/);
    }
  });
});

test("check-upstream checks the recorded commit: it must be in core and hold the vendored bytes", () => {
  withRepository(({ root, demo, core, lock }) => {
    // A commit core does not have.
    writeLock(demo, { ...lock, commit: "f".repeat(40) });
    const unknown = run(root, ["--core", core]);
    assert.equal(unknown.status, 1);
    assert.match(unknown.stderr, /^UPSTREAM_DRIFT demo\/UPSTREAM\.json: commit ffffffffffff is not in the core checkout$/m);

    // A later core commit that changed the file, recorded as if it held the vendored copy.
    writeFileSync(path.join(core, "lib/answer.mjs"), "export const answer = 43;\n");
    git(core, ["commit", "-q", "-am", "change"]);
    writeFileSync(path.join(core, "lib/answer.mjs"), VENDORED);
    const later = git(core, ["rev-parse", "HEAD"]);
    writeLock(demo, { ...lock, commit: later });
    const wrong = run(root, ["--core", core]);
    assert.equal(wrong.status, 1);
    assert.equal(wrong.stderr, `UPSTREAM_DRIFT demo/src/answer.mjs: core's lib/answer.mjs at ${later.slice(0, 12)} is not the vendored copy\n`);

    // Back on the right commit, everything passes again.
    writeLock(demo, lock);
    assert.equal(run(root, ["--core", core]).status, 0);
  });
});

test("check-upstream refuses an UPSTREAM.json that pins nothing or names paths outside the package", () => {
  withRepository(({ root, demo, lock }) => {
    const cases = [
      [{}, /repository is missing/],
      [{ ...lock, commit: "0123456789abcdef" }, /commit is not a full 40-character commit id/],
      [{ ...lock, files: [], fixtures: [] }, /it pins no files and no fixtures/],
      [{ ...lock, files: [{ ...lock.files[0], vendored: "../../outside.mjs" }] }, /files\[0\] needs relative upstream and vendored paths/],
      [{ ...lock, fixtures: [{ ...lock.fixtures[0], generator: "/abs/generate.mjs" }] }, /fixtures\[0\] needs relative directory and generator paths/],
      [{ ...lock, files: [{ ...lock.files[0], sha256: "abc" }] }, /files\[0\] needs relative upstream and vendored paths and a sha-256/],
      [{ ...lock, files: [{ ...lock.files[0], upstream: "/etc/answer.mjs" }] }, /files\[0\] needs relative upstream/],
      [{ ...lock, files: [{ ...lock.files[0], vendored: "." }] }, /files\[0\] needs relative upstream and vendored paths/],
      [{ ...lock, fixtures: [{ ...lock.fixtures[0], directory: "test/../../fixture" }] }, /fixtures\[0\] needs relative directory/],
      [{ ...lock, fixtures: [{ ...lock.fixtures[0], sha256: "F".repeat(64) }] }, /fixtures\[0\] needs relative directory and generator paths and a sha-256/],
      [{ ...lock, files: [{ ...lock.files[0], vendored: "./src/answer.mjs" }] }, /files\[0\] needs relative upstream and vendored paths/],
      [{ ...lock, files: [{ ...lock.files[0], upstream: "lib/./answer.mjs" }] }, /files\[0\] needs relative upstream/],
      [{ ...lock, fixtures: [{ ...lock.fixtures[0], directory: "test/fixture/" }] }, /fixtures\[0\] needs relative directory/],
      [{ ...lock, fixtures: [{ ...lock.fixtures[0], generator: "scripts//generate.mjs" }] }, /fixtures\[0\] needs relative directory and generator paths/],
    ];
    for (const [bad, message] of cases) {
      writeLock(demo, bad);
      const result = run(root, []);
      assert.equal(result.status, 1, JSON.stringify(bad));
      assert.match(result.stderr, message);
    }
    writeFileSync(path.join(demo, "UPSTREAM.json"), "{not json");
    assert.match(run(root, []).stderr, /^UPSTREAM_DRIFT demo\/UPSTREAM\.json: invalid: /m);
  });
});

test("check-upstream reports only the lock's problems when the lock is invalid", () => {
  withRepository(({ root, demo, lock }) => {
    writeLock(demo, { ...lock, commit: "short" });
    writeFileSync(path.join(demo, "src/answer.mjs"), "export const answer = 43;\n");
    const result = run(root, []);
    assert.equal(result.status, 1);
    assert.equal(result.stderr, "UPSTREAM_DRIFT demo/UPSTREAM.json: invalid: commit is not a full 40-character commit id\n");
  });
});

test("check-upstream says so when --core is not the root of a git checkout", () => {
  withRepository(({ root, core }) => {
    const plain = path.join(root, "plain-core");
    cpSync(core, plain, { recursive: true, filter: source => path.basename(source) !== ".git" });
    const notGit = run(root, ["--core", plain]);
    assert.equal(notGit.status, 1);
    assert.match(notGit.stderr, /^UPSTREAM_DRIFT core: cannot check recorded commits: .*plain-core is not a git checkout$/m);
    assert.doesNotMatch(notGit.stderr, /is not in the core checkout/);

    const nested = path.join(core, "nested-copy");
    cpSync(plain, nested, { recursive: true });
    const inside = run(root, ["--core", nested]);
    assert.equal(inside.status, 1);
    assert.match(inside.stderr, /^UPSTREAM_DRIFT core: cannot check recorded commits: .*nested-copy is not the root of a git checkout/m);
  });
});

test("check-upstream shows the error a failing generator threw, not a stack location", () => {
  withRepository(({ root, demo, core }) => {
    writeFileSync(path.join(demo, "scripts/generate.mjs"), "throw new TypeError(\"generator broke\");\n");
    const result = run(root, ["--core", core]);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /^UPSTREAM_DRIFT demo\/test\/fixture: regenerating from core failed: TypeError: generator broke$/m);
  });
});

test("check-upstream refuses symbolic links and paths of the wrong type, in the package and in core", () => {
  withRepository(({ root, demo, core }) => {
    const outside = path.join(root, "outside");
    writeTree(outside, { "answer.mjs": VENDORED, "fixture/bag.txt": "fixture\n", "fixture/data/one.txt": "one\n", "generate.mjs": GENERATOR });

    // The vendored file is a link to an identical file outside the package.
    rmSync(path.join(demo, "src/answer.mjs"));
    symlinkSync(path.join(outside, "answer.mjs"), path.join(demo, "src/answer.mjs"));
    assert.match(run(root, []).stderr, /^UPSTREAM_DRIFT demo\/src\/answer\.mjs: is a symbolic link$/m);

    // A directory on the way is a link that leads outside the package.
    rmSync(path.join(demo, "src"), { recursive: true });
    symlinkSync(outside, path.join(demo, "src"));
    assert.match(run(root, []).stderr, /^UPSTREAM_DRIFT demo\/src\/answer\.mjs: leads outside its directory$/m);

    // The vendored path names a directory.
    rmSync(path.join(demo, "src"));
    mkdirSync(path.join(demo, "src/answer.mjs"), { recursive: true });
    assert.match(run(root, []).stderr, /^UPSTREAM_DRIFT demo\/src\/answer\.mjs: is not a file$/m);
    rmSync(path.join(demo, "src"), { recursive: true });
    writeTree(demo, { "src/answer.mjs": VENDORED });

    // The fixture directory is a link, then missing, then a file.
    renameSync(path.join(demo, "test/fixture"), path.join(root, "moved-fixture"));
    symlinkSync(path.join(outside, "fixture"), path.join(demo, "test/fixture"));
    assert.match(run(root, []).stderr, /^UPSTREAM_DRIFT demo\/test\/fixture: is a symbolic link$/m);
    rmSync(path.join(demo, "test/fixture"));
    assert.match(run(root, []).stderr, /^UPSTREAM_DRIFT demo\/test\/fixture: missing$/m);
    writeFileSync(path.join(demo, "test/fixture"), "");
    assert.match(run(root, []).stderr, /^UPSTREAM_DRIFT demo\/test\/fixture: is not a directory$/m);
    rmSync(path.join(demo, "test/fixture"));
    renameSync(path.join(root, "moved-fixture"), path.join(demo, "test/fixture"));

    // The generator is a link to a script outside the package.
    rmSync(path.join(demo, "scripts/generate.mjs"));
    symlinkSync(path.join(outside, "generate.mjs"), path.join(demo, "scripts/generate.mjs"));
    assert.match(run(root, ["--core", core]).stderr, /^UPSTREAM_DRIFT demo\/scripts\/generate\.mjs: is a symbolic link$/m);
    rmSync(path.join(demo, "scripts/generate.mjs"));
    writeFileSync(path.join(demo, "scripts/generate.mjs"), GENERATOR);

    // Core's upstream file is a link to an identical file outside core.
    rmSync(path.join(core, "lib/answer.mjs"));
    symlinkSync(path.join(outside, "answer.mjs"), path.join(core, "lib/answer.mjs"));
    assert.match(run(root, ["--core", core]).stderr, /^UPSTREAM_DRIFT demo\/src\/answer\.mjs: core's lib\/answer\.mjs is a symbolic link$/m);
    rmSync(path.join(core, "lib/answer.mjs"));
    writeFileSync(path.join(core, "lib/answer.mjs"), VENDORED);
    assert.equal(run(root, ["--core", core]).status, 0);
  });
});

test("check-upstream accepts a name that only starts with two dots, and refuses a symlinked package", () => {
  withRepository(({ root, demo, lock }) => {
    writeTree(demo, { "..vendor/answer.mjs": VENDORED });
    writeLock(demo, { ...lock, files: [{ ...lock.files[0], vendored: "..vendor/answer.mjs" }] });
    assert.deepEqual(run(root, []), { status: 0, stdout: "UPSTREAM_OK files=1 fixtures=1\n", stderr: "" });
    writeLock(demo, lock);

    renameSync(demo, path.join(root, "demo-elsewhere"));
    symlinkSync(path.join(root, "demo-elsewhere"), demo);
    const linked = run(root, []);
    assert.equal(linked.status, 1);
    assert.equal(linked.stderr, "UPSTREAM_DRIFT demo: is a symbolic link; a package must be a directory in this repository\n");
  });
});

test("check-upstream shows the command that failed when a generator fails with nothing on stderr", () => {
  withRepository(({ root, demo, core }) => {
    writeFileSync(path.join(demo, "scripts/generate.mjs"), "process.exit(3);\n");
    const result = run(root, ["--core", core]);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /^UPSTREAM_DRIFT demo\/test\/fixture: regenerating from core failed: Command failed: /m);
  });
});

test("check-upstream reports a generator that exits cleanly but writes no fixture", () => {
  withRepository(({ root, demo, core }) => {
    writeFileSync(path.join(demo, "scripts/generate.mjs"), "// writes nothing\n");
    const result = run(root, ["--core", core]);
    assert.equal(result.status, 1);
    assert.equal(result.stderr, "UPSTREAM_DRIFT demo/test/fixture: core's writer produced no fixture\n");
  });
});

test("check-upstream ignores a git repository chosen by the environment", () => {
  withRepository(({ root, core }) => {
    const env = { ...process.env, GIT_DIR: path.join(root, "no-such-git-dir"), GIT_WORK_TREE: root, GIT_CONFIG_COUNT: "1", GIT_CONFIG_KEY_0: "core.bare", GIT_CONFIG_VALUE_0: "maybe" };
    assert.deepEqual(run(root, ["--core", core], env), { status: 0, stdout: "UPSTREAM_OK files=1 fixtures=1 core=checked\n", stderr: "" });
  });
});

test("treeDigest refuses a root that is a symbolic link or not a directory", () => {
  const scratch = mkdtempSync(path.join(tmpdir(), "wpx-tree-digest-test-"));
  try {
    writeTree(path.join(scratch, "real"), FIXTURE);
    symlinkSync(path.join(scratch, "real"), path.join(scratch, "link"));
    assert.equal(typeof treeDigest(path.join(scratch, "real")), "string");
    assert.throws(() => treeDigest(path.join(scratch, "link")), /is not a directory/);
    assert.throws(() => treeDigest(path.join(scratch, "real/bag.txt")), /is not a directory/);
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
});
