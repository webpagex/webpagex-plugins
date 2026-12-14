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

import { closeSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, rmSync, writeSync } from "node:fs";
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
        || typeof entry.postType !== "string" || args === null || typeof args !== "object" || Array.isArray(args) || args.siteId !== siteId) {
        throw new StateError(`${file} has an invalid pending entry for ${JSON.stringify(name)}`);
      }
      pending[name] = entry;
    }
  }
  return { format: STATE_FORMAT, origin, siteId, posts, pending };
}

export function saveState(projectDir, state) {
  const file = statePath(projectDir);
  mkdirSync(path.dirname(file), { recursive: true });
  const sorted = map => Object.fromEntries(Object.keys(map).sort().map(name => [name, map[name]]));
  const temporary = `${file}.${process.pid}.tmp`;
  const document = { format: state.format, origin: state.origin, siteId: state.siteId, posts: sorted(state.posts) };
  if (Object.keys(state.pending).length > 0) document.pending = sorted(state.pending);
  const handle = openSync(temporary, "w", 0o600);
  try {
    writeSync(handle, `${JSON.stringify(document, null, 2)}\n`);
    fsyncSync(handle);
  } finally {
    closeSync(handle);
  }
  renameSync(temporary, file);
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

/** Takes the project's lock, or refuses if another live run holds it. Returns the release function. */
export function acquireLock(projectDir) {
  const file = path.join(projectDir, ".wpx-astro", "lock");
  mkdirSync(path.dirname(file), { recursive: true });
  const owner = `${process.pid}@${hostname()}`;
  for (let attempt = 0; attempt < 2; attempt += 1) {
    let handle;
    try {
      handle = openSync(file, "wx");
    } catch (error) {
      if (error.code !== "EEXIST") throw new StateError(`cannot create ${file}: ${error.message}`);
      if (attempt === 0 && lockIsStale(file)) {
        rmSync(file, { force: true });
        continue;
      }
      throw new StateError(`another wpx-astro run is using this project; if none is, delete ${file}`);
    }
    writeSync(handle, `${owner}\n`);
    closeSync(handle);
    return () => rmSync(file, { force: true });
  }
  throw new StateError(`cannot take ${file}`);
}

/** A lock left by a run on this machine whose process is gone. */
function lockIsStale(file) {
  let text;
  try {
    text = readFileSync(file, "utf8").trim();
  } catch {
    return false;
  }
  const match = /^(\d+)@(.+)$/.exec(text);
  if (!match || match[2] !== hostname()) return false;
  try {
    process.kill(Number(match[1]), 0);
    return false;
  } catch (error) {
    return error.code === "ESRCH";
  }
}
