// wpx-astro: sends the Markdown entries of an Astro content collection to a
// WebpageX Site as Posts, over the Site's MCP endpoint.
//
//   wpx-astro check                 compile every entry; no network
//   wpx-astro push                  create or update a draft Post per entry
//   wpx-astro publish <file>...     ask the Site to publish those entries
//   wpx-astro publish --all         ... or every entry not marked draft: true
//
// Publishing goes through the Site's own policy. The Site answers allow,
// requires-approval or deny; this tool reports the answer and never approves.

import { randomUUID } from "node:crypto";
import { lstatSync, readdirSync, readFileSync, realpathSync } from "node:fs";
import path from "node:path";
import { createMcpClient, endpointProblem, McpError } from "./mcp-client.mjs";
import { buildPost, PostError } from "./post.mjs";
import { acquireLock, loadState, saveState, StateError } from "./state.mjs";

export const EXIT = Object.freeze({ ok: 0, failed: 1, usage: 2, auth: 3, quota: 4, legalHold: 5, conflict: 6 });

const CONFIG_FILE = "wpx-astro.config.json";
const CONFIG_KEYS = new Set(["endpoint", "siteId", "locale", "contentDir", "postType", "categoryIds", "tagIds"]);
const UUIDV7 = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const PASSWORD_ENV = "WPX_AGENT_APPLICATION_PASSWORD";

const USAGE = `Usage: wpx-astro <check|push|publish> [options]

  check                  compile every entry and report problems; sends nothing
  push                   create or update one draft Post per entry
  publish <file>...      publish the named entries (paths inside the content directory)
  publish --all          publish every entry that is not draft: true

Options:
  --config <file>        config file (default ./${CONFIG_FILE})
  --password-file <file> read the Agent Application Password from a file
                         (otherwise from ${PASSWORD_ENV})

Exit codes: 0 done, 1 a Post failed, 2 usage or content problem, 3 credential
refused, 4 Site quota reached, 5 legal hold, 6 the Post changed on the Site.
`;

class UsageError extends Error {}

function parseArgs(argv) {
  const options = { command: null, files: [], all: false, config: null, passwordFile: null };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--config" || arg === "--password-file") {
      const value = argv[i + 1];
      if (value === undefined || value.startsWith("--")) throw new UsageError(`${arg} needs a value`);
      options[arg === "--config" ? "config" : "passwordFile"] = value;
      i += 1;
    } else if (arg === "--all") options.all = true;
    else if (arg === "--help" || arg === "-h") options.command = "help";
    else if (arg.startsWith("-")) throw new UsageError(`unknown option ${arg}`);
    else if (options.command === null) options.command = arg;
    else options.files.push(arg);
  }
  if (options.command === null) throw new UsageError("no command given");
  if (!["check", "push", "publish", "help"].includes(options.command)) throw new UsageError(`unknown command ${options.command}`);
  if (options.command !== "publish" && (options.files.length > 0 || options.all)) throw new UsageError(`${options.command} takes no files`);
  if (options.command === "publish" && options.all === (options.files.length > 0)) throw new UsageError("publish needs either file names or --all");
  return options;
}

function inside(parent, child) {
  const relative = path.relative(parent, child);
  return relative === "" || (relative !== ".." && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative));
}

function loadConfig(cwd, configOption) {
  const file = path.resolve(cwd, configOption ?? CONFIG_FILE);
  let config;
  try {
    config = JSON.parse(readFileSync(file, "utf8"));
  } catch (error) {
    throw new UsageError(error.code === "ENOENT" ? `no ${path.basename(file)} found in ${path.dirname(file)}` : `cannot read ${file}: ${error.message}`);
  }
  if (config === null || typeof config !== "object" || Array.isArray(config)) throw new UsageError(`${file} must hold a JSON object`);
  const unknown = Object.keys(config).filter(key => !CONFIG_KEYS.has(key));
  if (unknown.length > 0) throw new UsageError(`${file} has unknown keys: ${unknown.join(", ")}`);
  if (typeof config.endpoint !== "string") throw new UsageError(`${file} needs endpoint, the Site's MCP URL`);
  const endpointError = endpointProblem(config.endpoint);
  if (endpointError) throw new UsageError(`${file}: ${endpointError}`);
  if (typeof config.siteId !== "string" || !UUIDV7.test(config.siteId)) throw new UsageError(`${file} needs siteId, the Site's id`);
  const projectDir = path.dirname(file);
  const contentDir = path.resolve(projectDir, config.contentDir ?? "src/content/posts");
  if (!inside(projectDir, contentDir)) throw new UsageError("contentDir must be inside the project");
  for (const key of ["categoryIds", "tagIds"]) {
    if (config[key] !== undefined && (!Array.isArray(config[key]) || config[key].some(id => typeof id !== "string" || !UUIDV7.test(id)))) {
      throw new UsageError(`${key} in ${file} must be a list of ids`);
    }
  }
  return {
    projectDir,
    contentDir,
    endpoint: config.endpoint,
    siteId: config.siteId,
    defaults: { locale: config.locale, postType: config.postType, categoryIds: config.categoryIds, tagIds: config.tagIds },
  };
}

/** Lists the collection's Markdown entries, refusing links and unsupported formats. */
function listEntries(contentDir, projectDir) {
  const entries = [];
  const problems = [];
  let realRoot;
  try {
    realRoot = realpathSync(contentDir);
  } catch {
    throw new UsageError(`content directory ${contentDir} does not exist`);
  }
  if (!inside(realpathSync(projectDir), realRoot)) throw new UsageError("contentDir must be inside the project, also after following links");
  const walk = relative => {
    const absolute = path.join(realRoot, relative);
    for (const dirent of readdirSync(absolute, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))) {
      if (dirent.name.startsWith(".") || dirent.name.startsWith("_")) continue;
      const name = relative === "" ? dirent.name : `${relative}/${dirent.name}`;
      if (dirent.isSymbolicLink()) problems.push(`${name}: symbolic links are not followed`);
      else if (dirent.isDirectory()) walk(name);
      else if (!dirent.isFile()) problems.push(`${name}: not a regular file`);
      else if (name.endsWith(".md")) entries.push(name);
      else if (/\.(mdx|markdown|mdoc)$/.test(name)) problems.push(`${name}: only .md entries are supported`);
    }
  };
  walk("");
  return { root: realRoot, entries, problems };
}

const MAX_ENTRY_BYTES = 1024 * 1024;
const UTF8 = new TextDecoder("utf-8", { fatal: true });

/** An entry's text, refused when it is too large or not UTF-8. */
function readEntry(root, name) {
  const file = path.join(root, name);
  const stat = lstatSync(file);
  if (!stat.isFile()) throw new PostError(name, "is not a regular file");
  if (stat.size > MAX_ENTRY_BYTES) throw new PostError(name, `is larger than ${MAX_ENTRY_BYTES} bytes`);
  const bytes = readFileSync(file);
  if (bytes.length > MAX_ENTRY_BYTES) throw new PostError(name, `is larger than ${MAX_ENTRY_BYTES} bytes`);
  try {
    return UTF8.decode(bytes);
  } catch {
    throw new PostError(name, "is not valid UTF-8");
  }
}

function compileAll(config, out) {
  const { root, entries, problems } = listEntries(config.contentDir, config.projectDir);
  const posts = [];
  for (const name of entries) {
    try {
      const post = buildPost(name, readEntry(root, name), config.defaults);
      if (post.ignored.length > 0) out(`note: ${name}: frontmatter not sent: ${post.ignored.join(", ")}`);
      posts.push(post);
    } catch (error) {
      if (!(error instanceof PostError)) throw error;
      problems.push(error.message);
    }
  }
  const seen = new Map();
  for (const post of posts) {
    const key = `${post.postType} ${post.locale} ${post.slug}`;
    if (seen.has(key)) problems.push(`${post.file}: slug ${post.slug} is also used by ${seen.get(key)}`);
    else seen.set(key, post.file);
  }
  return { posts, problems };
}

function readPassword(options, env, cwd) {
  if (options.passwordFile !== null) {
    const file = path.resolve(cwd, options.passwordFile);
    let stat;
    try {
      stat = lstatSync(file);
    } catch {
      throw new UsageError(`cannot read the password file ${file}`);
    }
    if (stat.isSymbolicLink()) throw new UsageError(`${file} is a symbolic link; name the file itself`);
    if (!stat.isFile()) throw new UsageError(`${file} is not a file`);
    if (process.platform !== "win32" && (stat.mode & 0o077) !== 0) throw new UsageError(`${file} can be read by other users; chmod 600 it`);
    return readFileSync(file, "utf8").replace(/\r?\n$/, "");
  }
  const value = env[PASSWORD_ENV];
  if (typeof value !== "string" || value === "") throw new UsageError(`set ${PASSWORD_ENV} or pass --password-file`);
  return value;
}

/** Server text made safe to print: no control or bidi characters, bounded length. */
function clean(value, max = 300) {
  return String(value).replace(/[\u0000-\u001f\u007f-\u009f‎‏‪-‮⁦-⁩]/g, "?").slice(0, max);
}

function describeError(error) {
  const hint = ["retry_same_input", "reconcile_first"].includes(error.retryDisposition) || error.code === "outcome_unconfirmed"
    ? " (running the same command again is safe)"
    : "";
  return `${clean(error.code)}: ${clean(error.message)}${hint}`;
}

const UNKNOWN_OUTCOME = "the outcome is unknown, and running the same command again is safe";

/** Checks the parts of a completed answer the state will keep. */
function answerProblem(tool, result, args) {
  const versionOk = value => Number.isInteger(value) && value >= 1;
  if (tool === "core__create_post") return UUIDV7.test(result.postId ?? "") && versionOk(result.version) ? null : "create";
  if (tool === "core__save_post") return versionOk(result.post?.version) && result.post?.postId === args.postId ? null : "save";
  const outcome = result.result;
  if (args.postId !== undefined && outcome?.postId !== args.postId) return "publish";
  return UUIDV7.test(outcome?.postId ?? "") && versionOk(outcome?.version) && typeof outcome?.publication?.disposition === "string" ? null : "publish";
}

async function runRemote(command, options, config, posts, io) {
  const password = readPassword(options, io.env, io.cwd);
  const client = createMcpClient({ endpoint: config.endpoint, presentation: password, fetch: io.fetch });
  const origin = new URL(config.endpoint).origin;

  let selected = posts;
  if (command === "publish") {
    if (options.all) selected = posts.filter(post => !post.draft);
    else {
      const byName = new Map(posts.map(post => [post.file, post]));
      selected = [];
      for (const name of options.files) {
        // Accept a path from the current directory or one inside the content directory.
        const fromCwd = path.relative(config.contentDir, path.resolve(io.cwd, name));
        const key = byName.has(fromCwd.split(path.sep).join("/")) ? fromCwd.split(path.sep).join("/") : name.split(path.sep).join("/");
        const post = byName.get(key);
        if (!post) throw new UsageError(`${name} is not an entry of the content directory`);
        if (post.draft) throw new UsageError(`${name} is marked draft: true`);
        // Naming the same entry twice publishes it once.
        if (!selected.includes(post)) selected.push(post);
      }
    }
  }

  const release = acquireLock(config.projectDir);
  try {
    const state = loadState(config.projectDir, { origin, siteId: config.siteId });
    io.out(`Site ${config.siteId} at ${origin}`);
    for (const [name, request] of Object.entries(state.pending)) {
      const entry = posts.find(post => post.file === name);
      if (entry === undefined) io.err(`note: ${clean(name)}: a request for this entry never got an answer; restore the file and run push to settle it`);
      else if (!selected.includes(entry)) io.err(`note: ${clean(name)}: a ${request.tool} for this entry never got an answer; run push or publish it to settle it`);
    }
    let exitCode = EXIT.ok;
    const worsen = code => {
      if (exitCode === EXIT.ok || (code !== EXIT.failed && exitCode === EXIT.failed)) exitCode = code;
    };

    /**
     * Sends one request and records its answer. Returns { stop } to end the
     * run, { ok: false } when this entry failed, or { ok: true }.
     */
    const send = async (file, request) => {
      const { tool, args, idempotencyKey, digest, postType } = request;
      const settle = () => {
        delete state.pending[file];
        saveState(config.projectDir, state);
      };
      let result;
      try {
        result = await client.callTool(tool, { ...args, idempotencyKey });
      } catch (error) {
        if (!(error instanceof McpError)) throw error;
        // The Site refuses these before it looks up the idempotency key, so they
        // say nothing about an earlier attempt: keep the request for the next run.
        if (error.kind === "auth" || error.kind === "site" || ["authorization_failed", "site_unavailable"].includes(error.code)) {
          io.err(`${file}: ${clean(error.message)}`);
          return { stop: EXIT.auth };
        }
        if (error.code === "tool_not_found") {
          io.err(`${file}: the Site does not offer ${tool} to this Application Password; check siteId and the Tools the password allows`);
          return { stop: EXIT.auth };
        }
        if (error.kind === "admission" && ["invalid_input", "idempotency_conflict"].includes(error.code)) {
          settle();
          io.err(`${file}: refused: ${describeError(error)}`);
          worsen(EXIT.failed);
          return { ok: false };
        }
        // Anything else leaves the outcome unknown: keep the request for the next run.
        io.err(`${file}: ${error.kind === "admission" ? describeError(error) : `${clean(error.message)}; ${UNKNOWN_OUTCOME}`}`);
        io.err(`${file}: if this keeps happening, the request waiting for it is under "pending" in .wpx-astro/state.json`);
        return { stop: EXIT.failed };
      }

      if (result.resultType !== "completed") {
        const error = result.error ?? { code: "unknown", message: "no detail given" };
        settle();
        io.err(`${file}: ${clean(result.resultType)}: ${describeError(error)}`);
        if (error.code === "site_quota_exceeded") return { stop: EXIT.quota };
        if (error.code === "legal_hold_active") return { stop: EXIT.legalHold };
        if (result.resultType === "conflict") {
          io.err(`${file}: the Post was changed in the Site since the last push; pull is not available yet, so bring that change into the file and set the entry's version in .wpx-astro/state.json`);
          worsen(EXIT.conflict);
        } else {
          if (error.code === "post_not_found") io.err(`${file}: the Post is gone from the Site; remove "${file}" from .wpx-astro/state.json to create it again`);
          worsen(EXIT.failed);
        }
        return { ok: false };
      }
      if (answerProblem(tool, result, args) !== null) {
        io.err(`${file}: the Site's answer to ${tool} is missing its Post id or version; ${UNKNOWN_OUTCOME}`);
        return { stop: EXIT.failed };
      }

      delete state.pending[file];
      const record = state.posts[file];
      if (tool === "core__create_post") {
        state.posts[file] = { postId: result.postId, version: result.version, digest, postType };
        io.out(`created ${file} -> ${result.postId}`);
      } else if (tool === "core__save_post") {
        // A save settled from a pending request may have no record yet (the
        // record is written with the answer), so the Post id comes from the request.
        state.posts[file] = { ...(record ?? {}), postId: record?.postId ?? args.postId, version: result.post.version, digest, postType };
        io.out(`${result.post.disposition === "unchanged" ? "unchanged in the Site" : "updated"} ${file} -> version ${result.post.version}`);
      } else {
        const outcome = result.result;
        const publication = outcome.publication;
        const published = { digest, disposition: clean(publication.disposition) };
        if (UUIDV7.test(publication.approvalRequestId ?? "")) published.approvalRequestId = publication.approvalRequestId;
        if (UUIDV7.test(publication.intendedPublicationId ?? "")) published.publicationId = publication.intendedPublicationId;
        state.posts[file] = { ...(record ?? {}), postId: outcome.postId, version: outcome.version, digest, postType, published };
        if (publication.disposition === "allow") io.out(`publishing ${file} -> ${clean(outcome.slug)}`);
        else if (publication.disposition === "requires-approval") io.out(`waiting for approval ${file}: a person must approve it in the Site`);
        else {
          const reasons = Array.isArray(publication.reasonCodes) && publication.reasonCodes.length > 0 ? publication.reasonCodes.map(code => clean(code)).join(", ") : "no reason given";
          io.err(`${file}: publishing was denied by the Site's policy: ${reasons}`);
          worsen(EXIT.failed);
        }
      }
      saveState(config.projectDir, state);
      return { ok: true };
    };

    for (const post of selected) {
      // An earlier request for this entry never got an answer: send it again,
      // unchanged and with its key, so the Site replays it rather than acting twice.
      const unanswered = state.pending[post.file];
      if (unanswered?.tool === "core__publish_post" && post.draft) {
        io.err(`${post.file}: a publish request for this entry never got an answer, and the entry is now draft: true, so it was not sent again; remove draft: true and run publish to settle it`);
        worsen(EXIT.failed);
        continue;
      }
      if (unanswered !== undefined) {
        io.out(`resending the unanswered ${unanswered.tool} for ${post.file}`);
        const outcome = await send(post.file, unanswered);
        if (outcome.stop !== undefined) return outcome.stop;
        if (!outcome.ok) continue;
      }

      const record = state.posts[post.file];
      if (record?.postType !== undefined && record.postType !== post.postType) {
        io.err(`${post.file}: its postType changed from ${record.postType} to ${post.postType}, which an existing Post cannot do`);
        worsen(EXIT.failed);
        continue;
      }
      const common = { siteId: config.siteId, locale: post.locale, slug: post.slug, body: post.content, categoryIds: post.categoryIds, tagIds: post.tagIds };
      let tool;
      let args;
      if (command === "push") {
        if (record && record.digest === post.digest) {
          io.out(`unchanged ${post.file}`);
          continue;
        }
        tool = record ? "core__save_post" : "core__create_post";
        args = record ? { ...common, postId: record.postId, expectedVersion: record.version } : { ...common, postType: post.postType };
      } else {
        const published = record?.published;
        if (published?.digest === post.digest && published.disposition === "allow") {
          io.out(`already published ${post.file}`);
          continue;
        }
        if (published?.digest === post.digest && published.disposition === "requires-approval" && options.all) {
          io.out(`still waiting for approval ${post.file} (name the file to ask for approval again)`);
          continue;
        }
        tool = "core__publish_post";
        args = record ? { ...common, postId: record.postId, expectedVersion: record.version } : { ...common, postType: post.postType };
      }
      const request = { tool, args, idempotencyKey: `wpx-astro.${randomUUID()}`, digest: post.digest, postType: post.postType };
      state.pending[post.file] = request;
      saveState(config.projectDir, state);
      const outcome = await send(post.file, request);
      if (outcome.stop !== undefined) return outcome.stop;
    }
    return exitCode;
  } finally {
    release();
  }
}

/**
 * Runs the CLI. Returns the exit code; never calls process.exit.
 * @param {string[]} argv
 * @param {{ cwd: string, env: Record<string, string | undefined>, out: (line: string) => void, err: (line: string) => void, fetch?: typeof fetch }} io
 */
export async function main(argv, io) {
  try {
    const options = parseArgs(argv);
    if (options.command === "help") {
      io.out(USAGE.trimEnd());
      return EXIT.ok;
    }
    const config = loadConfig(io.cwd, options.config);
    const { posts, problems } = compileAll(config, io.out);
    for (const problem of problems) io.err(problem);
    if (problems.length > 0) return EXIT.usage;
    if (options.command === "check") {
      for (const post of posts) io.out(`ok ${post.file} -> ${post.slug} (${post.postType}, ${post.locale}${post.draft ? ", draft" : ""})`);
      return EXIT.ok;
    }
    return await runRemote(options.command, options, config, posts, io);
  } catch (error) {
    if (error instanceof UsageError) {
      io.err(`wpx-astro: ${clean(error.message, 2000)}`);
      if (/no command|unknown command|unknown option|needs a value|takes no files|either file names/.test(error.message)) io.err(USAGE.trimEnd());
      return EXIT.usage;
    }
    if (error instanceof StateError) {
      io.err(`wpx-astro: ${clean(error.message, 2000)}`);
      return EXIT.usage;
    }
    if (error instanceof McpError && error.kind === "config") {
      io.err(`wpx-astro: ${clean(error.message, 2000)}`);
      return EXIT.usage;
    }
    throw error;
  }
}
