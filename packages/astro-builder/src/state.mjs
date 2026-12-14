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

import { createHash, randomUUID } from "node:crypto";
import { chmodSync, closeSync, fsyncSync, linkSync, lstatSync, mkdirSync, openSync, readdirSync, readFileSync, renameSync, rmSync, unlinkSync, writeSync } from "node:fs";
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
 * the release function, which removes the lock only while it still holds this
 * run's own owner text.
 *
 * The lock is written in full under a random temporary name and then linked
 * into place, so it is never seen empty and is never replaced: linking fails
 * while a lock is there. Each run's owner text is unique (it ends in a random
 * id) and a lock file is never rewritten, so its text identifies it.
 *
 * A lock left by a run on this machine whose process is gone is cleared before
 * this run takes its own (see clearDeadLock), and that clearing can only ever
 * remove the dead run's file, however many runs try at once.
 */
export function acquireLock(projectDir) {
  const directory = stateDirectory(projectDir);
  const file = path.join(directory, "lock");
  const owner = `${process.pid}@${hostname()} ${randomUUID()}`;
  for (let attempt = 0; attempt < 3; attempt += 1) {
    if (createExclusive(file, owner)) {
      return () => {
        try {
          if (readLock(file) === owner) unlinkSync(file);
        } catch {
          // Releasing must not hide the run's own error; a lock left behind
          // is reported, with its path, by the next run.
        }
      };
    }
    if (!clearDeadLock(file)) break;
  }
  const claims = deadClaims(file);
  throw new StateError(`another wpx-astro run is using this project; if none is, delete ${[file, ...claims].join(" and ")}`);
}

/**
 * Puts `text` at `file` unless something is already there. Answers whether it
 * did. The text is written to a temporary file first and then linked into
 * place, which never replaces an existing file.
 */
function createExclusive(file, text) {
  const temporary = `${file}.${randomUUID()}.tmp`;
  try {
    const handle = openSync(temporary, "wx", 0o600);
    try {
      writeSync(handle, `${text}\n`);
      fsyncSync(handle);
    } finally {
      closeSync(handle);
    }
    try {
      linkSync(temporary, file);
      return true;
    } catch (error) {
      if (error.code === "EEXIST") return false;
      throw error;
    }
  } catch (error) {
    if (error instanceof StateError) throw error;
    const links = ["EPERM", "ENOTSUP", "EOPNOTSUPP", "ENOSYS"].includes(error.code) ? " (the lock needs a file system that supports hard links)" : "";
    throw new StateError(`cannot create ${file}: ${error.message}${links}`);
  } finally {
    rmSync(temporary, { force: true });
  }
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

/**
 * Removes the lock at `file` if it was left by a run that is gone. Answers
 * whether the name is now free to take.
 *
 * Several runs may find the same dead lock. Each one first claims that lock by
 * linking it to a name made from its text (lock.dead-<hash>); only one link to
 * that name can succeed, so only one run goes on. The winner then reads its
 * claim: if the text is the dead run's, the file at `file` is the dead lock
 * (nothing else removes a dead run's lock, and a new lock cannot appear while
 * the name is taken), so it removes it and then its claim. If the text is
 * another's, a live run took the lock in between, and it only drops its claim.
 * A run that dies between the link and the removal leaves the claim behind,
 * and the next run asks for both files to be deleted rather than guessing.
 */
function clearDeadLock(file) {
  const stat = lstatOrNull(file);
  if (stat === null) return true;
  if (stat.isSymbolicLink() || !stat.isFile()) throw new StateError(`${file} is not a regular file; remove it`);
  const text = readLock(file);
  if (text === null) return lstatOrNull(file) === null;
  if (!lockIsStale(text)) return false;
  const claim = `${file}.dead-${createHash("sha256").update(text).digest("hex").slice(0, 32)}`;
  try {
    linkSync(file, claim);
  } catch (error) {
    if (error.code === "ENOENT") return true;
    if (error.code === "EEXIST") return false;
    throw new StateError(`cannot claim ${file}: ${error.message}`);
  }
  // Asked again once the claim holds the file still: a lock in an older
  // format has no random id, so the same text could now be a live run's.
  if (readLock(claim) !== text || !lockIsStale(text)) {
    rmSync(claim, { force: true });
    return false;
  }
  try {
    unlinkSync(file);
  } catch (error) {
    if (error.code !== "ENOENT") throw new StateError(`cannot remove ${file}: ${error.message}`);
  }
  rmSync(claim, { force: true });
  return true;
}

/** Claims on dead locks left behind by a run that stopped while clearing one. */
function deadClaims(file) {
  const prefix = `${path.basename(file)}.dead-`;
  try {
    return readdirSync(path.dirname(file)).filter(name => name.startsWith(prefix)).map(name => path.join(path.dirname(file), name));
  } catch {
    return [];
  }
}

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
