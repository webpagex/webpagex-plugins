// The builder's memory of what it sent: one record per Markdown file, keyed by
// its path inside the content directory, with the Post it became, the version
// the Site last reported and the digest of the content that version holds.
// It lives in <project>/.wpx-astro/state.json and is written atomically after
// every Tool call. Before a call that changes the Site, the whole request and
// its random idempotency key are written down as pending. If the run stops
// before the answer arrives, the next run first sends that same request again
// with the same key, so the Site replays its answer instead of acting twice,
// and only then sends anything new for the entry. A lock file keeps two runs
// from writing the state at once.
//
// Nothing here follows a symbolic link: .wpx-astro, state.json and the lock
// must be a real directory and real files, so a link planted in the project
// cannot make a run write somewhere else.

import { randomUUID } from "node:crypto";
import { chmodSync, closeSync, fstatSync, fsyncSync, linkSync, lstatSync, mkdirSync, openSync, readFileSync, renameSync, rmSync, unlinkSync, writeSync } from "node:fs";
import { hostname } from "node:os";
import path from "node:path";

export const STATE_FORMAT = "wpx-astro.state.v1";
const UUIDV7 = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const DIGEST = /^[A-Za-z0-9_-]{43}$/;
const KEY = /^[A-Za-z0-9._~-]{16,128}$/;
const TOOLS = new Set(["core__create_post", "core__save_post", "core__publish_post"]);

export class StateError extends Error {
  constructor(message) {
    super(message);
    this.name = "StateError";
  }
}

export function statePath(projectDir) {
  return path.join(projectDir, ".wpx-astro", "state.json");
}

/** lstat that answers null for a path that does not exist. */
function lstatOrNull(target) {
  try {
    return lstatSync(target);
  } catch (error) {
    if (error.code === "ENOENT") return null;
    throw new StateError(`cannot read ${target}: ${error.message}`);
  }
}

/** Refuses a path that exists but is a symbolic link or not a regular file. */
function checkRegularFile(target) {
  const stat = lstatOrNull(target);
  if (stat && (stat.isSymbolicLink() || !stat.isFile())) throw new StateError(`${target} is not a regular file; remove it`);
  return stat;
}

/** Makes <project>/.wpx-astro (mode 700) if needed, and refuses one that is a link or not a directory. */
function stateDirectory(projectDir) {
  const directory = path.join(projectDir, ".wpx-astro");
  const stat = lstatOrNull(directory);
  if (stat === null) {
    try {
      mkdirSync(directory, { mode: 0o700 });
    } catch (error) {
      if (error.code !== "EEXIST") throw new StateError(`cannot create ${directory}: ${error.message}`);
    }
  }
  const made = lstatSync(directory);
  if (made.isSymbolicLink() || !made.isDirectory()) throw new StateError(`${directory} is not a directory; remove it`);
  // A directory an earlier version made with the default mode is narrowed too.
  if (process.platform !== "win32" && (made.mode & 0o077) !== 0 && made.uid === process.getuid?.()) {
    try {
      chmodSync(directory, 0o700);
    } catch {
      // Leave it; the files inside are still 600.
    }
  }
  return directory;
}

function checkRecord(file, record) {
  const bad = message => new StateError(`state entry ${JSON.stringify(file)} ${message}; delete .wpx-astro/state.json only if you mean to create every Post again`);
  if (record === null || typeof record !== "object" || Array.isArray(record)) throw bad("is not an object");
  if (!UUIDV7.test(record.postId ?? "")) throw bad("has no valid postId");
  if (!Number.isInteger(record.version) || record.version < 1) throw bad("has no valid version");
  if (!DIGEST.test(record.digest ?? "")) throw bad("has no valid digest");
  if (record.published !== undefined && (typeof record.published !== "object" || !DIGEST.test(record.published?.digest ?? ""))) throw bad("has an invalid published record");
}

/**
 * Loads the state for this Site. A state written for another Site or endpoint
 * is refused rather than reused, because its Post ids mean nothing there.
 */
export function loadState(projectDir, { origin, siteId }) {
  const file = statePath(projectDir);
  const directory = lstatOrNull(path.dirname(file));
  if (directory && (directory.isSymbolicLink() || !directory.isDirectory())) throw new StateError(`${path.dirname(file)} is not a directory; remove it`);
  checkRegularFile(file);
  let text;
  try {
    text = readFileSync(file, "utf8");
  } catch (error) {
    if (error.code === "ENOENT") return { format: STATE_FORMAT, origin, siteId, posts: Object.create(null), pending: Object.create(null) };
    throw new StateError(`cannot read ${file}: ${error.message}`);
  }
  let state;
  try {
    state = JSON.parse(text);
  } catch {
    throw new StateError(`${file} is not valid JSON`);
  }
  if (state?.format !== STATE_FORMAT || typeof state.posts !== "object" || state.posts === null || Array.isArray(state.posts)) {
    throw new StateError(`${file} is not a ${STATE_FORMAT} file`);
  }
  if (state.origin !== origin || state.siteId !== siteId) {
    throw new StateError(`${file} belongs to Site ${state.siteId} at ${state.origin}, not ${siteId} at ${origin}; if nothing was ever created there, delete it`);
  }
  const posts = Object.create(null);
  for (const [name, record] of Object.entries(state.posts)) {
    checkRecord(name, record);
    posts[name] = record;
  }
  const pending = Object.create(null);
  if (state.pending !== undefined) {
    if (typeof state.pending !== "object" || state.pending === null || Array.isArray(state.pending)) throw new StateError(`${file} has an invalid pending list`);
    for (const [name, entry] of Object.entries(state.pending)) {
      const args = entry?.args;
      if (!TOOLS.has(entry?.tool) || !KEY.test(entry.idempotencyKey ?? "") || !DIGEST.test(entry.digest ?? "")
        || typeof entry.postType !== "string" || args === null || typeof args !== "object" || Array.isArray(args) || args.siteId !== siteId
        || (entry.tool === "core__save_post" && !UUIDV7.test(args.postId ?? ""))
        || (entry.tool !== "core__create_post" && args.postId !== undefined && !UUIDV7.test(args.postId))
        || (args.postId !== undefined && (!Number.isInteger(args.expectedVersion) || args.expectedVersion < 1))) {
        throw new StateError(`${file} has an invalid pending entry for ${JSON.stringify(name)}`);
      }
      pending[name] = entry;
    }
  }
  return { format: STATE_FORMAT, origin, siteId, posts, pending };
}

export function saveState(projectDir, state) {
  const file = path.join(stateDirectory(projectDir), "state.json");
  checkRegularFile(file);
  const sorted = map => Object.fromEntries(Object.keys(map).sort().map(name => [name, map[name]]));
  // A fresh random name opened with "wx" never follows or truncates a file that is already there.
  const temporary = `${file}.${randomUUID()}.tmp`;
  const document = { format: state.format, origin: state.origin, siteId: state.siteId, posts: sorted(state.posts) };
  if (Object.keys(state.pending).length > 0) document.pending = sorted(state.pending);
  let written = false;
  try {
    const handle = openSync(temporary, "wx", 0o600);
    try {
      writeSync(handle, `${JSON.stringify(document, null, 2)}\n`);
      fsyncSync(handle);
    } finally {
      closeSync(handle);
    }
    renameSync(temporary, file);
    written = true;
  } finally {
    if (!written) rmSync(temporary, { force: true });
  }
  try {
    const directory = openSync(path.dirname(file), "r");
    try {
      fsyncSync(directory);
    } finally {
      closeSync(directory);
    }
  } catch {
    // Not every platform can sync a directory.
  }
}

/**
 * Takes the project's lock, or refuses if another live run holds it. Returns
 * the release function, which removes the lock only while it is still this
 * run's own file.
 *
 * A lock left by a run on this machine whose process is gone is taken over,
 * but only under a second, short-lived lock (lock.takeover), and only after
 * reading the lock again there: two runs that both find the same stale lock
 * cannot both remove it, and neither can remove a lock that a live run has
 * just taken. A lock.takeover left by a run that died while holding it is
 * stale in the same way, and is cleared before the takeover (see
 * clearStaleGuard), so a crash at any point never needs a manual fix.
 */
export function acquireLock(projectDir) {
  const directory = stateDirectory(projectDir);
  const file = path.join(directory, "lock");
  const owner = `${process.pid}@${hostname()} ${randomUUID()}`;
  const guard = path.join(directory, "lock.takeover");
  const busy = () => new StateError(`another wpx-astro run is using this project; if none is, delete ${file}${lstatOrNull(guard) ? ` and ${guard}` : ""}`);
  for (let attempt = 0; attempt < 2; attempt += 1) {
    const held = createExclusive(file, owner);
    if (held) {
      return () => {
        try {
          if (sameFile(file, held) && readLock(file) === owner) unlinkSync(file);
        } catch {
          // Releasing must not hide the run's own error; a lock left behind
          // is reported, with its path, by the next run.
        }
      };
    }
    if (attempt > 0 || !takeOverStaleLock(directory, file)) throw busy();
  }
  throw busy();
}

/** Creates `file` with `text` unless something is already there; answers its dev and ino, or null. */
function createExclusive(file, text) {
  let handle;
  try {
    handle = openSync(file, "wx", 0o600);
  } catch (error) {
    if (error.code === "EEXIST") return null;
    throw new StateError(`cannot create ${file}: ${error.message}`);
  }
  try {
    writeSync(handle, `${text}\n`);
    fsyncSync(handle);
    const { dev, ino } = fstatSync(handle);
    return { dev, ino };
  } finally {
    closeSync(handle);
  }
}

function sameFile(file, identity) {
  const stat = lstatOrNull(file);
  return stat !== null && stat.isFile() && !stat.isSymbolicLink() && stat.dev === identity.dev && stat.ino === identity.ino;
}

/** The lock's text, or null when it is gone, not a regular file or unreadable. */
function readLock(file) {
  try {
    const stat = lstatSync(file);
    if (stat.isSymbolicLink() || !stat.isFile()) return null;
    return readFileSync(file, "utf8").trim();
  } catch {
    return null;
  }
}

/** Removes `file` if it is a stale lock, while holding lock.takeover. Answers whether it did. */
function takeOverStaleLock(directory, file) {
  const guard = path.join(directory, "lock.takeover");
  const owner = `${process.pid}@${hostname()} ${randomUUID()}`;
  let held = createExclusive(guard, owner);
  if (!held && clearStaleGuard(guard)) held = createExclusive(guard, owner);
  if (!held) return false;
  try {
    const stat = lstatOrNull(file);
    if (stat === null) return true;
    if (stat.isSymbolicLink() || !stat.isFile()) throw new StateError(`${file} is not a regular file; remove it`);
    if (!isStale(file, stat)) return false;
    // Still the same stale file: nobody can replace it while we hold the guard,
    // because taking it over needs the guard and creating it needs it gone.
    if (!sameFile(file, stat)) return false;
    unlinkSync(file);
    return true;
  } finally {
    if (sameFile(guard, held)) unlinkSync(guard);
  }
}

/**
 * Removes a lock.takeover left by a run that died while holding it. Answers
 * whether it removed one.
 *
 * The guard is moved aside under a random name before it is removed, and the
 * file that was moved is checked to be the one judged stale. If another run
 * cleared the stale guard and took a new one in between, the move caught that
 * live guard instead: it is linked back in place (which never replaces a file)
 * and nothing is removed, so a live guard is never lost.
 */
function clearStaleGuard(guard) {
  const stat = lstatOrNull(guard);
  if (stat === null || stat.isSymbolicLink() || !stat.isFile() || !isStale(guard, stat)) return false;
  const aside = `${guard}.${randomUUID()}.stale`;
  try {
    renameSync(guard, aside);
  } catch (error) {
    if (error.code === "ENOENT") return false;
    throw new StateError(`cannot move ${guard} aside: ${error.message}`);
  }
  if (sameFile(aside, stat)) {
    rmSync(aside, { force: true });
    return true;
  }
  try {
    linkSync(aside, guard);
  } catch {
    // A guard is in place again; the one moved aside is no longer needed there.
  }
  rmSync(aside, { force: true });
  return false;
}

/**
 * Whether the lock file `file`, as `stat` saw it, is stale: written by a run
 * on this machine whose process is gone, or still empty well after it was
 * created (the run died between creating it and writing its owner). It must
 * still be the same file after it is read.
 */
function isStale(file, stat) {
  const text = readLock(file);
  if (!sameFile(file, stat)) return false;
  if (text === "") return Date.now() - stat.mtimeMs > EMPTY_LOCK_GRACE_MS;
  return lockIsStale(text);
}

/** How long an empty lock file is taken to be one still being written. */
const EMPTY_LOCK_GRACE_MS = 60_000;

/** A lock written by a run on this machine whose process is gone. */
function lockIsStale(text) {
  const match = /^(\d+)@(\S+)(?: [0-9a-f-]{36})?$/.exec(text ?? "");
  if (!match || match[2] !== hostname()) return false;
  try {
    process.kill(Number(match[1]), 0);
    return false;
  } catch (error) {
    return error.code === "ESRCH";
  }
}
