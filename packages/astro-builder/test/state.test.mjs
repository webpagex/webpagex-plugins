// Tests for the state file and the project lock: neither follows a symbolic
// link, the lock is the run's own file until it releases it, and a stale lock
// is taken over only once.

import assert from "node:assert/strict";
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { hostname, tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";

import { acquireLock, loadState, saveState, StateError } from "../src/state.mjs";

const SITE = { origin: "https://site.example", siteId: "019b0000-0000-7000-8000-000000000001" };
const POST_ID = "019b0000-0000-7000-8000-0000000000a1";
const canLink = process.platform !== "win32";

function inProject(use) {
  const dir = realpathSync(mkdtempSync(path.join(tmpdir(), "wpx-astro-state-")));
  try {
    return use(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function sampleState() {
  const state = loadState("/nonexistent-wpx-astro-project", SITE);
  state.posts["a.md"] = { postId: POST_ID, version: 1, digest: "A".repeat(43), postType: "article" };
  return state;
}

test("the state directory is made private, the state file is written without leftovers and read back", () => {
  inProject(dir => {
    saveState(dir, sampleState());
    const directory = path.join(dir, ".wpx-astro");
    if (process.platform !== "win32") {
      assert.equal(lstatSync(directory).mode & 0o777, 0o700);
      assert.equal(lstatSync(path.join(directory, "state.json")).mode & 0o777, 0o600);
    }
    assert.deepEqual(readdirSync(directory), ["state.json"]);
    assert.equal(loadState(dir, SITE).posts["a.md"].postId, POST_ID);
  });
});

test("a symbolic link in place of .wpx-astro or state.json is refused, and nothing is written through it", { skip: !canLink }, () => {
  inProject(dir => {
    const elsewhere = path.join(dir, "elsewhere");
    mkdirSync(elsewhere);
    symlinkSync(elsewhere, path.join(dir, ".wpx-astro"));
    assert.throws(() => saveState(dir, sampleState()), StateError);
    assert.throws(() => loadState(dir, SITE), /\.wpx-astro is not a directory/);
    assert.throws(() => acquireLock(dir), /\.wpx-astro is not a directory/);
    assert.deepEqual(readdirSync(elsewhere), []);
  });
  inProject(dir => {
    const target = path.join(dir, "target.json");
    writeFileSync(target, "keep\n");
    mkdirSync(path.join(dir, ".wpx-astro"));
    symlinkSync(target, path.join(dir, ".wpx-astro/state.json"));
    assert.throws(() => loadState(dir, SITE), /state\.json is not a regular file/);
    assert.throws(() => saveState(dir, sampleState()), /state\.json is not a regular file/);
    assert.equal(readFileSync(target, "utf8"), "keep\n");
  });
});

test("a symbolic link in place of the lock is not followed or removed", { skip: !canLink }, () => {
  inProject(dir => {
    const target = path.join(dir, "target");
    writeFileSync(target, `999999999@${hostname()}\n`);
    mkdirSync(path.join(dir, ".wpx-astro"));
    symlinkSync(target, path.join(dir, ".wpx-astro/lock"));
    assert.throws(() => acquireLock(dir), /lock is not a regular file/);
    assert.equal(lstatSync(path.join(dir, ".wpx-astro/lock")).isSymbolicLink(), true);
    assert.equal(readFileSync(target, "utf8"), `999999999@${hostname()}\n`);
    assert.equal(existsSync(path.join(dir, ".wpx-astro/lock.takeover")), false);
  });
});

test("the lock is private, refuses a second run, and is released only while it is still this run's file", () => {
  inProject(dir => {
    const lock = path.join(dir, ".wpx-astro/lock");
    const release = acquireLock(dir);
    if (process.platform !== "win32") assert.equal(lstatSync(lock).mode & 0o777, 0o600);
    assert.match(readFileSync(lock, "utf8"), new RegExp(`^${process.pid}@\\S+ [0-9a-f-]{36}\\n$`));
    assert.throws(() => acquireLock(dir), /another wpx-astro run is using this project/);

    // Another run's lock now stands in its place: releasing must leave it.
    rmSync(lock);
    writeFileSync(lock, `${process.pid}@${hostname()} 00000000-0000-4000-8000-000000000000\n`);
    release();
    assert.equal(existsSync(lock), true);
    rmSync(lock);

    const again = acquireLock(dir);
    again();
    assert.equal(existsSync(lock), false);
  });
});

// This runs the two acquisitions one after the other; the interleaved race is
// covered by the takeover-guard test below and by the protocol in state.mjs.
test("a stale lock is taken over, and a second run then finds the live lock", () => {
  inProject(dir => {
    mkdirSync(path.join(dir, ".wpx-astro"));
    const lock = path.join(dir, ".wpx-astro/lock");
    writeFileSync(lock, `999999999@${hostname()}\n`);
    const first = acquireLock(dir);
    // A second run that also found the old lock stale now finds the first run's live lock.
    assert.throws(() => acquireLock(dir), /another wpx-astro run is using this project/);
    assert.equal(existsSync(path.join(dir, ".wpx-astro/lock.takeover")), false);
    first();
    assert.equal(existsSync(lock), false);
  });
});

test("a takeover already under way makes the run wait its turn rather than remove the lock", () => {
  inProject(dir => {
    mkdirSync(path.join(dir, ".wpx-astro"));
    const lock = path.join(dir, ".wpx-astro/lock");
    writeFileSync(lock, `999999999@${hostname()}\n`);
    writeFileSync(path.join(dir, ".wpx-astro/lock.takeover"), `${process.pid}@${hostname()}\n`);
    assert.throws(() => acquireLock(dir), /another wpx-astro run is using this project; if none is, delete .*lock and .*lock\.takeover$/);
    assert.equal(readFileSync(lock, "utf8"), `999999999@${hostname()}\n`);
  });
});

test("a lock from another machine, or one that cannot be read as a lock, is never taken over", () => {
  for (const text of ["999999999@another-host.invalid\n", "\n", "not a lock\n"]) {
    inProject(dir => {
      mkdirSync(path.join(dir, ".wpx-astro"));
      writeFileSync(path.join(dir, ".wpx-astro/lock"), text);
      assert.throws(() => acquireLock(dir), /another wpx-astro run is using this project/);
    });
  }
});

test("a state directory made with a wider mode is narrowed to 700", { skip: process.platform === "win32" }, () => {
  inProject(dir => {
    mkdirSync(path.join(dir, ".wpx-astro"), { mode: 0o755 });
    chmodSync(path.join(dir, ".wpx-astro"), 0o755);
    saveState(dir, sampleState());
    assert.equal(lstatSync(path.join(dir, ".wpx-astro")).mode & 0o777, 0o700);
  });
});
