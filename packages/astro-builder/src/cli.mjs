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
import { createMcpClient, McpError } from "./mcp-client.mjs";
import { buildPost, digestOf, PostError } from "./post.mjs";
import { loadState, saveState, StateError } from "./state.mjs";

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
  return relative === "" || (!relative.startsWith("..") && !path.isAbsolute(relative));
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
function listEntries(contentDir) {
  const entries = [];
  const problems = [];
  let realRoot;
  try {
    realRoot = realpathSync(contentDir);
  } catch {
    throw new UsageError(`content directory ${contentDir} does not exist`);
  }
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

function compileAll(config, out) {
  const { root, entries, problems } = listEntries(config.contentDir);
  const posts = [];
  for (const name of entries) {
    try {
      const post = buildPost(name, readFileSync(path.join(root, name), "utf8"), config.defaults);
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
    if (process.platform !== "win32" && (stat.mode & 0o077) !== 0) throw new UsageError(`${file} is readable by other users; chmod 600 it`);
    return readFileSync(file, "utf8").replace(/\r?\n$/, "");
  }
  const value = env[PASSWORD_ENV];
  if (typeof value !== "string" || value === "") throw new UsageError(`set ${PASSWORD_ENV} or pass --password-file`);
  return value;
}

/** Maps a Tool's error code to an exit code; null means "this Post only". */
function stopCodeFor(error) {
  if (error.code === "site_quota_exceeded") return EXIT.quota;
  if (error.code === "legal_hold_active") return EXIT.legalHold;
  return null;
}

function describeError(error) {
  const hint = error.retryDisposition === "retry_same_input" || error.code === "outcome_unconfirmed"
    ? " (running the same command again is safe)"
    : "";
  return `${error.code}: ${error.message}${hint}`;
}

async function runRemote(command, options, config, posts, io) {
  const password = readPassword(options, io.env, io.cwd);
  const client = createMcpClient({ endpoint: config.endpoint, presentation: password, fetch: io.fetch });
  const origin = new URL(config.endpoint).origin;
  const state = loadState(config.projectDir, { origin, siteId: config.siteId });
  let exitCode = EXIT.ok;
  const worsen = code => {
    if (exitCode === EXIT.ok || (code !== EXIT.failed && exitCode === EXIT.failed)) exitCode = code;
  };

  let selected = posts;
  if (command === "publish") {
    if (options.all) selected = posts.filter(post => !post.draft);
    else {
      const byName = new Map(posts.map(post => [post.file, post]));
      selected = [];
      for (const name of options.files) {
        const post = byName.get(name.split(path.sep).join("/"));
        if (!post) throw new UsageError(`${name} is not an entry of the content directory`);
        if (post.draft) throw new UsageError(`${name} is marked draft: true`);
        selected.push(post);
      }
    }
  }

  for (const post of selected) {
    const record = state.posts[post.file];
    const common = { siteId: config.siteId, locale: post.locale, slug: post.slug, body: post.content, categoryIds: post.categoryIds, tagIds: post.tagIds };
    let tool;
    let args;
    if (command === "push") {
      if (record && record.digest === post.digest) {
        io.out(`unchanged ${post.file}`);
        continue;
      }
      if (record) {
        tool = "core__save_post";
        args = { ...common, postId: record.postId, expectedVersion: record.version };
      } else {
        tool = "core__create_post";
        args = { ...common, postType: post.postType };
      }
    } else {
      if (record?.published?.digest === post.digest && record.published.disposition === "allow") {
        io.out(`already published ${post.file}`);
        continue;
      }
      args = record
        ? { ...common, postId: record.postId, expectedVersion: record.version }
        : { ...common, postType: post.postType };
      tool = "core__publish_post";
    }

    // Reuse the key of an unanswered identical request, so the Site replays it.
    const request = digestOf({ tool, args });
    const earlier = state.pending[post.file];
    const reuse = earlier !== undefined && earlier.tool === tool && earlier.request === request;
    if (earlier !== undefined && !reuse) {
      io.err(`note: ${post.file}: an earlier ${earlier.tool} for this entry never got an answer and the entry has changed since; check the Site for a duplicate Post`);
    }
    const idempotencyKey = reuse ? earlier.idempotencyKey : `wpx-astro.${randomUUID()}`;
    state.pending[post.file] = { tool, idempotencyKey, request };
    saveState(config.projectDir, state);
    const settle = () => {
      delete state.pending[post.file];
      saveState(config.projectDir, state);
    };

    let result;
    try {
      result = await client.callTool(tool, { ...args, idempotencyKey });
    } catch (error) {
      if (!(error instanceof McpError)) throw error;
      if (error.kind === "auth" || error.kind === "site" || error.code === "authorization_failed") {
        settle();
        io.err(`${post.file}: ${error.message}`);
        return EXIT.auth;
      }
      if (error.kind === "admission" && (error.code === "invalid_input" || error.code === "not_found")) {
        settle();
        io.err(`${post.file}: refused: ${describeError(error)}`);
        worsen(EXIT.failed);
        continue;
      }
      // Anything else leaves the outcome unknown: keep the key for the next run.
      io.err(`${post.file}: ${error.kind === "admission" ? describeError(error) : `${error.message}; the outcome is unknown, and running the same command again is safe`}`);
      return EXIT.failed;
    }
    delete state.pending[post.file];

    if (result.resultType !== "completed") {
      const error = result.error ?? { code: "unknown", message: "no detail given" };
      const stop = stopCodeFor(error);
      io.err(`${post.file}: ${result.resultType}: ${describeError(error)}`);
      saveState(config.projectDir, state);
      if (stop !== null) return stop;
      if (result.resultType === "conflict") {
        io.err(`${post.file}: the Post was changed on the Site since the last push; pull is not available yet, so reconcile it in the Site`);
        worsen(EXIT.conflict);
      } else worsen(EXIT.failed);
      continue;
    }

    if (tool === "core__create_post") {
      state.posts[post.file] = { postId: result.postId, version: result.version, digest: post.digest };
      io.out(`created ${post.file} -> ${result.postId}`);
    } else if (tool === "core__save_post") {
      state.posts[post.file] = { ...record, version: result.post.version, digest: post.digest };
      io.out(`${result.post.disposition === "unchanged" ? "unchanged on the Site" : "updated"} ${post.file} -> version ${result.post.version}`);
    } else {
      const outcome = result.result;
      const publication = outcome.publication ?? {};
      const published = { digest: post.digest, disposition: publication.disposition };
      if (publication.approvalRequestId) published.approvalRequestId = publication.approvalRequestId;
      if (publication.intendedPublicationId) published.publicationId = publication.intendedPublicationId;
      state.posts[post.file] = { ...(record ?? {}), postId: outcome.postId, version: outcome.version, digest: post.digest, published };
      if (publication.disposition === "allow") io.out(`publishing ${post.file} -> ${outcome.slug}`);
      else if (publication.disposition === "requires-approval") io.out(`waiting for approval ${post.file}: a person must approve it in the Site`);
      else {
        const reasons = Array.isArray(publication.reasonCodes) && publication.reasonCodes.length > 0 ? publication.reasonCodes.join(", ") : "no reason given";
        io.err(`${post.file}: publishing was denied by the Site's policy: ${reasons}`);
        worsen(EXIT.failed);
      }
    }
    saveState(config.projectDir, state);
  }
  return exitCode;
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
      io.err(`wpx-astro: ${error.message}`);
      if (/no command|unknown command|unknown option|needs a value|takes no files|either file names/.test(error.message)) io.err(USAGE.trimEnd());
      return EXIT.usage;
    }
    if (error instanceof StateError) {
      io.err(`wpx-astro: ${error.message}`);
      return EXIT.usage;
    }
    if (error instanceof McpError && error.kind === "config") {
      io.err(`wpx-astro: ${error.message}`);
      return EXIT.usage;
    }
    throw error;
  }
}
