import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { hostname, tmpdir } from "node:os";
import path from "node:path";
import { after, afterEach, before, describe, test } from "node:test";
import { EXIT, main } from "../src/cli.mjs";
import { PASSWORD, SITE_ID, startFakeSite } from "./fake-mcp-server.mjs";

const scratch = mkdtempSync(path.join(tmpdir(), "wpx-astro-cli-"));
after(() => rmSync(scratch, { recursive: true, force: true }));

let projectCount = 0;

function post(title, body = "Some text.", extra = "") {
  return `---\ntitle: ${JSON.stringify(title)}\ngeneration: human\n${extra}---\n${body}\n`;
}

/** A project with a config and the given entries (path -> text). */
function project(endpoint, entries, config = {}) {
  projectCount += 1;
  const dir = path.join(scratch, `p${projectCount}`);
  mkdirSync(path.join(dir, "src/content/posts"), { recursive: true });
  writeFileSync(path.join(dir, "wpx-astro.config.json"), JSON.stringify({ endpoint, siteId: SITE_ID, locale: "en", ...config }));
  for (const [name, text] of Object.entries(entries)) {
    const file = path.join(dir, "src/content/posts", name);
    mkdirSync(path.dirname(file), { recursive: true });
    writeFileSync(file, text);
  }
  return dir;
}

async function run(dir, argv, { env = { WPX_AGENT_APPLICATION_PASSWORD: PASSWORD }, fetch } = {}) {
  const out = [];
  const err = [];
  const code = await main(argv, { cwd: dir, env, out: line => out.push(line), err: line => err.push(line), fetch });
  return { code, out: out.join("\n"), err: err.join("\n") };
}

function state(dir) {
  return JSON.parse(readFileSync(path.join(dir, ".wpx-astro/state.json"), "utf8"));
}

const noNetwork = () => {
  throw new Error("network used");
};

describe("check", () => {
  test("compiles every entry without touching the network", async () => {
    const dir = project("https://site.example/mcp", { "a.md": post("A"), "nested/b.md": post("B", "Text.", "draft: true\n"), "_skip.md": "not an entry" });
    const result = await run(dir, ["check"], { fetch: noNetwork, env: {} });
    assert.equal(result.code, EXIT.ok, result.err);
    assert.match(result.out, /^ok a\.md -> a \(article, en\)$/m);
    assert.match(result.out, /^ok nested\/b\.md -> nested-b \(article, en, draft\)$/m);
    assert.doesNotMatch(result.out, /_skip/);
  });

  const problems = [
    ["missing generation", { "a.md": "---\ntitle: A\n---\nText.\n" }, /a\.md: frontmatter needs generation/],
    ["missing title", { "a.md": "---\ngeneration: human\n---\nText.\n" }, /a\.md: frontmatter needs a title/],
    ["an image", { "a.md": post("A", "![x](https://e.example/x.png)") }, /a\.md: line 5: images are not supported yet/],
    ["raw HTML", { "a.md": post("A", "<div>x</div>") }, /HTML blocks are not supported/],
    ["a level-1 heading", { "a.md": post("A", "# Title again") }, /level-1 heading/],
    ["a relative link", { "a.md": post("A", "[home](/about)") }, /absolute http\(s\) URL/],
    ["a javascript link", { "a.md": post("A", "[x](javascript:alert(1))") }, /link/],
    ["an unknown post type", { "a.md": post("A", "Text.", "postType: product\n") }, /postType must be one of/],
    ["a bad slug", { "a.md": post("A", "Text.", "slug: Not_OK\n") }, /slug "Not_OK"/],
    ["a duplicate slug", { "a.md": post("A"), "b.md": post("B", "Text.", "slug: a\n") }, /b\.md: slug a is also used by a\.md/],
    ["an MDX entry", { "a.mdx": post("A") }, /a\.mdx: only \.md entries are supported/],
    ["a bad category id", { "a.md": post("A", "Text.", "categoryIds: [nope]\n") }, /categoryIds holds "nope"/],
  ];
  for (const [name, entries, expected] of problems) {
    test(`refuses ${name}`, async () => {
      const dir = project("https://site.example/mcp", entries);
      const result = await run(dir, ["check"], { fetch: noNetwork });
      assert.equal(result.code, EXIT.usage);
      assert.match(result.err, expected);
    });
  }

  test("refuses a symbolic link in the collection", { skip: process.platform === "win32" ? "making a symbolic link needs extra rights on Windows" : false }, async () => {
    const dir = project("https://site.example/mcp", { "a.md": post("A") });
    writeFileSync(path.join(dir, "outside.md"), post("Outside"));
    symlinkSync(path.join(dir, "outside.md"), path.join(dir, "src/content/posts/linked.md"));
    const result = await run(dir, ["check"], { fetch: noNetwork });
    assert.equal(result.code, EXIT.usage);
    assert.match(result.err, /linked\.md: symbolic links are not followed/);
  });

  test("reads the config named by --config, relative to the current directory", async () => {
    const dir = project("https://site.example/mcp", { "a.md": post("A") });
    mkdirSync(path.join(dir, "site/notes"), { recursive: true });
    writeFileSync(path.join(dir, "site/notes/b.md"), post("B"));
    writeFileSync(path.join(dir, "site/other.json"), JSON.stringify({ endpoint: "https://site.example/mcp", siteId: SITE_ID, locale: "en", contentDir: "notes" }));
    const result = await run(dir, ["check", "--config", "site/other.json"], { fetch: noNetwork, env: {} });
    assert.equal(result.code, EXIT.ok, result.err);
    assert.match(result.out, /^ok b\.md -> b \(article, en\)$/m);
    assert.doesNotMatch(result.out, /a\.md/);
  });

  test("reports frontmatter it does not send", async () => {
    const dir = project("https://site.example/mcp", { "a.md": post("A", "Text.", "pubDate: 2026-01-01\nheroImage: x.png\n") });
    const result = await run(dir, ["check"], { fetch: noNetwork });
    assert.equal(result.code, EXIT.ok);
    assert.match(result.out, /note: a\.md: frontmatter not sent: heroImage, pubDate/);
  });

  test("refuses bad configs", async () => {
    const cases = [
      [{ extra: 1 }, /unknown keys: extra/],
      [{ siteId: "x" }, /needs siteId/],
      [{ contentDir: "../elsewhere" }, /contentDir must be inside the project/],
      [{ tagIds: ["x"] }, /tagIds .* must be a list of ids/],
    ];
    for (const [config, expected] of cases) {
      const dir = project("https://site.example/mcp", { "a.md": post("A") }, config);
      const result = await run(dir, ["check"], { fetch: noNetwork });
      assert.equal(result.code, EXIT.usage, JSON.stringify(config));
      assert.match(result.err, expected);
    }
  });

  test("refuses bad usage", async () => {
    const dir = project("https://site.example/mcp", { "a.md": post("A") });
    for (const argv of [[], ["deploy"], ["check", "a.md"], ["publish"], ["publish", "--all", "a.md"], ["push", "--config"], ["push", "--force"]]) {
      const result = await run(dir, argv, { fetch: noNetwork });
      assert.equal(result.code, EXIT.usage, argv.join(" "));
      assert.match(result.err, /Usage: wpx-astro/);
    }
  });
});

describe("push and publish against a fake Site", () => {
  let site;
  let hooks;
  before(async () => {
    hooks = {};
    site = await startFakeSite({
      beforeTool: (...args) => hooks.beforeTool?.(...args),
      beforeHttp: (...args) => hooks.beforeHttp?.(...args),
      afterTool: (...args) => hooks.afterTool?.(...args),
      publication: (...args) => (hooks.publication ?? (() => ({ disposition: "allow", intendedPublicationId: "019b0000-0000-7000-8000-00000000f001", workflowRunId: "019b0000-0000-7000-8000-00000000f002" })))(...args),
    });
  });
  after(() => site.close());
  // Every request the builder sends must be one a Site accepts as a request.
  afterEach(() => {
    const errors = site.protocolErrors.splice(0);
    assert.deepEqual(errors, []);
  });
  const reset = () => {
    hooks.beforeTool = undefined;
    hooks.beforeHttp = undefined;
    hooks.afterTool = undefined;
    hooks.publication = undefined;
    site.calls.length = 0;
  };

  test("creates drafts, skips unchanged entries and saves changed ones", async () => {
    reset();
    const dir = project(site.endpoint, { "a.md": post("A"), "b.md": post("B") });
    let result = await run(dir, ["push"]);
    assert.equal(result.code, EXIT.ok, result.err);
    assert.deepEqual(site.calls.map(call => call.name), ["core__create_post", "core__create_post"]);
    assert.deepEqual(site.protocolErrors, []);
    const created = site.calls[0].args;
    assert.equal(created.postType, "article");
    assert.equal(created.body.title, "A");
    assert.equal(created.body.generation, "human");
    assert.deepEqual(created.categoryIds, []);
    const first = state(dir);
    assert.equal(first.siteId, SITE_ID);
    assert.equal(first.posts["a.md"].version, 1);

    site.calls.length = 0;
    result = await run(dir, ["push"]);
    assert.equal(result.code, EXIT.ok);
    assert.deepEqual(site.calls, []);
    assert.match(result.out, /unchanged a\.md/);

    writeFileSync(path.join(dir, "src/content/posts/a.md"), post("A", "New text."));
    result = await run(dir, ["push"]);
    assert.equal(result.code, EXIT.ok, result.err);
    assert.deepEqual(site.calls.map(call => [call.name, call.args.postId, call.args.expectedVersion]), [["core__save_post", first.posts["a.md"].postId, 1]]);
    assert.equal(state(dir).posts["a.md"].version, 2);
    assert.match(result.out, /updated a\.md -> version 2/);
  });

  test("a push whose answer was lost is replayed with the same key, not created twice", async () => {
    reset();
    const dir = project(site.endpoint, { "a.md": post("Replay"), "b.md": post("Next") });
    hooks.afterTool = () => ({ status: 502, body: { error: "bad_gateway" } });
    let result = await run(dir, ["push"]);
    assert.equal(result.code, EXIT.failed);
    assert.match(result.err, /a\.md: .*the outcome is unknown, and running the same command again is safe/);
    assert.equal(site.calls.length, 1);
    const pending = state(dir).pending["a.md"];
    assert.equal(pending.tool, "core__create_post");
    const postsBefore = site.posts.size;

    hooks.afterTool = undefined;
    result = await run(dir, ["push"]);
    assert.equal(result.code, EXIT.ok, result.err);
    assert.equal(site.calls[1].args.idempotencyKey, pending.idempotencyKey);
    assert.equal(site.posts.size, postsBefore + 1);
    assert.equal(state(dir).pending, undefined);
    assert.ok(state(dir).posts["a.md"].postId);
  });

  test("two projects with the same entry get two Posts", async () => {
    reset();
    const first = project(site.endpoint, { "same.md": post("Same") });
    const second = project(site.endpoint, { "same.md": post("Same") });
    assert.equal((await run(first, ["push"])).code, EXIT.ok);
    assert.equal((await run(second, ["push"])).code, EXIT.ok);
    assert.notEqual(state(first).posts["same.md"].postId, state(second).posts["same.md"].postId);
  });

  test("a lost create is resent before the edited entry is saved", async () => {
    reset();
    const dir = project(site.endpoint, { "a.md": post("A") });
    hooks.afterTool = () => ({ status: 502, body: {} });
    assert.equal((await run(dir, ["push"])).code, EXIT.failed);
    hooks.afterTool = undefined;
    const postsBefore = site.posts.size;
    writeFileSync(path.join(dir, "src/content/posts/a.md"), post("A", "Changed."));
    const result = await run(dir, ["push"]);
    assert.equal(result.code, EXIT.ok, result.err);
    assert.match(result.out, /resending the unanswered core__create_post for a\.md/);
    assert.deepEqual(site.calls.map(call => call.name), ["core__create_post", "core__create_post", "core__save_post"]);
    assert.equal(site.posts.size, postsBefore);
    assert.equal(state(dir).posts["a.md"].version, 2);
  });

  test("a lost create followed by publish publishes the one Post", async () => {
    reset();
    const dir = project(site.endpoint, { "a.md": post("A") });
    hooks.afterTool = () => ({ status: 502, body: {} });
    assert.equal((await run(dir, ["push"])).code, EXIT.failed);
    hooks.afterTool = undefined;
    const postsBefore = site.posts.size;
    const result = await run(dir, ["publish", "a.md"]);
    assert.equal(result.code, EXIT.ok, result.err);
    assert.equal(site.posts.size, postsBefore);
    assert.equal(site.calls[2].args.postId, state(dir).posts["a.md"].postId);
    assert.equal(state(dir).posts["a.md"].published.disposition, "allow");
  });

  test("a lost save does not turn the next push into a conflict", async () => {
    reset();
    const dir = project(site.endpoint, { "a.md": post("A") });
    assert.equal((await run(dir, ["push"])).code, EXIT.ok);
    writeFileSync(path.join(dir, "src/content/posts/a.md"), post("A", "Two."));
    hooks.afterTool = () => ({ status: 502, body: {} });
    assert.equal((await run(dir, ["push"])).code, EXIT.failed);
    hooks.afterTool = undefined;
    writeFileSync(path.join(dir, "src/content/posts/a.md"), post("A", "Three."));
    const result = await run(dir, ["push"]);
    assert.equal(result.code, EXIT.ok, result.err);
    assert.equal(state(dir).posts["a.md"].version, 3);
  });

  const WRONG = { WPX_AGENT_APPLICATION_PASSWORD: `v1.019b0000-0000-7000-8000-0000000000bb.${"B".repeat(43)}` };

  test("a refused credential stops the run and records no Post", async () => {
    reset();
    const dir = project(site.endpoint, { "a.md": post("A"), "b.md": post("B") });
    const result = await run(dir, ["push"], { env: WRONG });
    assert.equal(result.code, EXIT.auth);
    assert.match(result.err, /Application Password was not accepted/);
    assert.deepEqual(state(dir).posts, {});
    assert.deepEqual(Object.keys(state(dir).pending), ["a.md"]);
  });

  for (const [name, refuse] of [
    ["a refused password", { env: WRONG }],
    ["an inactive Site", { http: () => ({ status: 409, body: { error: "site_unavailable" } }) }],
    ["authorization_failed", { tool: () => ({ content: [{ type: "text", text: JSON.stringify({ resultType: "failed", code: "authorization_failed", message: "no", retryDisposition: "no_retry" }) }], isError: true }) }],
    ["tool_not_found", { tool: () => ({ content: [{ type: "text", text: JSON.stringify({ resultType: "failed", code: "tool_not_found", message: "Tool not found.", retryDisposition: "no_retry" }) }], isError: true }) }],
  ]) {
    test(`a lost create survives ${name} on the resend and is never duplicated`, async () => {
      reset();
      const dir = project(site.endpoint, { "a.md": post("A") });
      hooks.afterTool = () => ({ status: 502, body: {} });
      assert.equal((await run(dir, ["push"])).code, EXIT.failed);
      hooks.afterTool = undefined;
      const postsBefore = site.posts.size;
      hooks.beforeHttp = refuse.http;
      hooks.beforeTool = refuse.tool;
      assert.equal((await run(dir, ["push"], refuse.env ? { env: refuse.env } : {})).code, EXIT.auth);
      hooks.beforeHttp = undefined;
      hooks.beforeTool = undefined;
      assert.equal((await run(dir, ["push"])).code, EXIT.ok);
      assert.equal(site.posts.size, postsBefore);
    });
  }

  test("an inactive Site counts as a credential problem", async () => {
    reset();
    hooks.beforeHttp = () => ({ status: 409, body: { error: "site_unavailable" } });
    const dir = project(site.endpoint, { "a.md": post("A") });
    const result = await run(dir, ["push"]);
    assert.equal(result.code, EXIT.auth);
    assert.match(result.err, /Site is not active/);
  });

  for (const [code, exit] of [["site_quota_exceeded", EXIT.quota], ["legal_hold_active", EXIT.legalHold]]) {
    test(`${code} stops the run with exit ${exit}`, async () => {
      reset();
      hooks.beforeTool = () => ({ content: [], structuredContent: { resultType: "failed", correlationId: "019b0000-0000-7000-8000-00000000e001", error: { code, message: "no", retryDisposition: "do_not_retry" } }, isError: true });
      const dir = project(site.endpoint, { "a.md": post("A"), "b.md": post("B") });
      const result = await run(dir, ["push"]);
      assert.equal(result.code, exit);
      assert.equal(site.calls.length, 1);
      assert.match(result.err, new RegExp(`a\\.md: failed: ${code}`));
    });
  }

  test("a version conflict is reported and the other entries still go", async () => {
    reset();
    const dir = project(site.endpoint, { "a.md": post("A"), "b.md": post("B") });
    assert.equal((await run(dir, ["push"])).code, EXIT.ok);
    const { postId } = state(dir).posts["a.md"];
    site.posts.get(postId).version = 5;
    writeFileSync(path.join(dir, "src/content/posts/a.md"), post("A", "Edited."));
    writeFileSync(path.join(dir, "src/content/posts/b.md"), post("B", "Edited."));
    const result = await run(dir, ["push"]);
    assert.equal(result.code, EXIT.conflict);
    assert.match(result.err, /a\.md: conflict: version_conflict/);
    assert.match(result.out, /updated b\.md -> version 2/);
    assert.equal(state(dir).posts["a.md"].version, 1);
  });

  test("an invalid entry fails alone; an unconfirmed outcome stops and says a rerun is safe", async () => {
    reset();
    hooks.beforeTool = (name, args) => args.body.title === "Bad" ? { content: [{ type: "text", text: JSON.stringify({ resultType: "failed", code: "invalid_input", message: "Post content is invalid.", retryDisposition: "no_retry" }) }], isError: true } : undefined;
    let dir = project(site.endpoint, { "a.md": post("Bad"), "b.md": post("Good") });
    let result = await run(dir, ["push"]);
    assert.equal(result.code, EXIT.failed);
    assert.match(result.err, /a\.md: refused: invalid_input/);
    assert.match(result.out, /created b\.md/);

    reset();
    hooks.beforeTool = () => ({ content: [{ type: "text", text: JSON.stringify({ resultType: "failed", code: "outcome_unconfirmed", message: "Could not confirm.", retryDisposition: "reconcile_first" }) }], isError: true });
    dir = project(site.endpoint, { "a.md": post("A"), "b.md": post("B") });
    result = await run(dir, ["push"]);
    assert.equal(result.code, EXIT.failed);
    assert.equal(site.calls.length, 1);
    assert.match(result.err, /running the same command again is safe/);
  });

  test("publish reports allow, requires-approval and deny, and never approves", async () => {
    reset();
    const dir = project(site.endpoint, { "a.md": post("A"), "b.md": post("B"), "c.md": post("C"), "d.md": post("D", "Text.", "draft: true\n") });
    assert.equal((await run(dir, ["push"])).code, EXIT.ok);
    const ids = Object.fromEntries(Object.entries(state(dir).posts).map(([name, record]) => [record.postId, name]));
    hooks.publication = postId => {
      const name = ids[postId];
      if (name === "b.md") return { disposition: "requires-approval", approvalRequestId: "019b0000-0000-7000-8000-00000000a001" };
      if (name === "c.md") return { disposition: "deny", reasonCodes: ["policy_blocked"] };
      return { disposition: "allow", intendedPublicationId: "019b0000-0000-7000-8000-00000000f001", workflowRunId: "019b0000-0000-7000-8000-00000000f002" };
    };
    site.calls.length = 0;
    let result = await run(dir, ["publish", "--all"]);
    assert.equal(result.code, EXIT.failed);
    assert.deepEqual(site.calls.map(call => call.name), ["core__publish_post", "core__publish_post", "core__publish_post"]);
    assert.ok(site.calls.every(call => !/approve/.test(call.name)));
    assert.match(result.out, /publishing a\.md -> a/);
    assert.match(result.out, /waiting for approval b\.md/);
    assert.match(result.err, /c\.md: publishing was denied by the Site's policy: policy_blocked/);
    const records = state(dir).posts;
    assert.equal(records["a.md"].published.disposition, "allow");
    assert.equal(records["b.md"].published.approvalRequestId, "019b0000-0000-7000-8000-00000000a001");
    assert.equal(records["d.md"].published, undefined);

    site.calls.length = 0;
    result = await run(dir, ["publish", "a.md"]);
    assert.equal(result.code, EXIT.ok);
    assert.deepEqual(site.calls, []);
    assert.match(result.out, /already published a\.md/);

    result = await run(dir, ["publish", "d.md"]);
    assert.equal(result.code, EXIT.usage);
    assert.match(result.err, /d\.md is marked draft: true/);
    result = await run(dir, ["publish", "zzz.md"]);
    assert.equal(result.code, EXIT.usage);
  });

  test("publish of an entry never pushed creates and publishes it in one call", async () => {
    reset();
    const dir = project(site.endpoint, { "a.md": post("Fresh") });
    const result = await run(dir, ["publish", "a.md"]);
    assert.equal(result.code, EXIT.ok, result.err);
    assert.equal(site.calls.length, 1);
    assert.equal(site.calls[0].args.postType, "article");
    assert.equal(site.calls[0].args.postId, undefined);
    assert.equal(state(dir).posts["a.md"].published.disposition, "allow");
  });

  test("refuses a state file written for another Site", async () => {
    reset();
    const dir = project(site.endpoint, { "a.md": post("A") });
    mkdirSync(path.join(dir, ".wpx-astro"));
    writeFileSync(path.join(dir, ".wpx-astro/state.json"), JSON.stringify({ format: "wpx-astro.state.v1", origin: "https://other.example", siteId: SITE_ID, posts: {} }));
    const result = await run(dir, ["push"]);
    assert.equal(result.code, EXIT.usage);
    assert.match(result.err, /belongs to Site/);
    assert.deepEqual(site.calls, []);
  });

  test("password handling", async () => {
    reset();
    const dir = project(site.endpoint, { "a.md": post("A") });
    let result = await run(dir, ["push"], { env: {} });
    assert.equal(result.code, EXIT.usage);
    assert.match(result.err, /set WPX_AGENT_APPLICATION_PASSWORD/);

    result = await run(dir, ["push"], { env: { WPX_AGENT_APPLICATION_PASSWORD: "hunter2" } });
    assert.equal(result.code, EXIT.usage);
    assert.match(result.err, /v1\.<id>\.<secret>/);
    assert.doesNotMatch(result.err, /hunter2/);

    const file = path.join(dir, "password");
    writeFileSync(file, `${PASSWORD}\n`);
    if (process.platform !== "win32") {
      chmodSync(file, 0o644);
      result = await run(dir, ["push", "--password-file", file], { env: {} });
      assert.equal(result.code, EXIT.usage);
      assert.match(result.err, /can be read by other users/);
      chmodSync(file, 0o640);
      result = await run(dir, ["push", "--password-file", file], { env: {} });
      assert.equal(result.code, EXIT.usage);
    }
    chmodSync(file, 0o600);
    if (process.platform !== "win32") {
      const link = path.join(dir, "password-link");
      symlinkSync(file, link);
      result = await run(dir, ["push", "--password-file", link], { env: {} });
      assert.equal(result.code, EXIT.usage);
      assert.match(result.err, /is a symbolic link; name the file itself/);
    }
    result = await run(dir, ["push", "--password-file", file], { env: {} });
    assert.equal(result.code, EXIT.ok, result.err);
  });

  test("credential and Tool refusals stop with exit 3", async () => {
    reset();
    hooks.beforeTool = () => ({ content: [{ type: "text", text: JSON.stringify({ resultType: "failed", code: "authorization_failed", message: "You are not authorized to perform this action.", retryDisposition: "no_retry" }) }], isError: true });
    let dir = project(site.endpoint, { "a.md": post("A"), "b.md": post("B") });
    let result = await run(dir, ["push"]);
    assert.equal(result.code, EXIT.auth);
    assert.equal(site.calls.length, 1);

    reset();
    dir = project(site.endpoint, { "a.md": post("A") }, { siteId: "019b0000-0000-7000-8000-000000000999" });
    result = await run(dir, ["push"]);
    assert.equal(result.code, EXIT.auth);
    assert.match(result.err, /does not offer core__create_post to this Application Password; check siteId/);
    assert.equal(state(dir).pending["a.md"].tool, "core__create_post");
  });

  test("a refused entry clears its pending request", async () => {
    reset();
    hooks.beforeTool = () => ({ content: [{ type: "text", text: JSON.stringify({ resultType: "failed", code: "invalid_input", message: "no", retryDisposition: "no_retry" }) }], isError: true });
    const dir = project(site.endpoint, { "a.md": post("A") });
    assert.equal((await run(dir, ["push"])).code, EXIT.failed);
    assert.equal(state(dir).pending, undefined);
  });

  test("a conflict outranks a plain failure, in either order", async () => {
    for (const conflicted of ["a.md", "b.md"]) {
      reset();
      const dir = project(site.endpoint, { "a.md": post("A"), "b.md": post("B") });
      assert.equal((await run(dir, ["push"])).code, EXIT.ok);
      site.posts.get(state(dir).posts[conflicted].postId).version = 9;
      hooks.beforeTool = (name, args) => args.body.title === (conflicted === "a.md" ? "B" : "A") ? { content: [{ type: "text", text: JSON.stringify({ resultType: "failed", code: "invalid_input", message: "no", retryDisposition: "no_retry" }) }], isError: true } : undefined;
      writeFileSync(path.join(dir, "src/content/posts/a.md"), post("A", "x"));
      writeFileSync(path.join(dir, "src/content/posts/b.md"), post("B", "x"));
      assert.equal((await run(dir, ["push"])).code, EXIT.conflict, conflicted);
    }
  });

  test("a Post deleted in the Site is explained", async () => {
    reset();
    const dir = project(site.endpoint, { "a.md": post("A") });
    assert.equal((await run(dir, ["push"])).code, EXIT.ok);
    site.posts.delete(state(dir).posts["a.md"].postId);
    writeFileSync(path.join(dir, "src/content/posts/a.md"), post("A", "x"));
    const result = await run(dir, ["push"]);
    assert.equal(result.code, EXIT.failed);
    assert.match(result.err, /the Post is gone from the Site; remove "a\.md" from \.wpx-astro\/state\.json/);
  });

  test("a malformed answer is neither saved nor printed raw", async () => {
    reset();
    hooks.beforeTool = () => ({ content: [], structuredContent: { resultType: "completed", correlationId: "x", postId: "\u001b[31mevil", version: 1, links: [] } });
    const dir = project(site.endpoint, { "a.md": post("A") });
    let result = await run(dir, ["push"]);
    assert.equal(result.code, EXIT.failed);
    assert.match(result.err, /missing its Post id or version; the outcome is unknown/);
    assert.deepEqual(state(dir).posts, {});

    reset();
    hooks.beforeTool = () => ({ content: [], structuredContent: { resultType: "failed", correlationId: "x", error: { code: "x\u001b[2J", message: "bad\u202eevil" } }, isError: true });
    result = await run(dir, ["push"]);
    assert.doesNotMatch(result.err, /[\u001b\u202e]/);
    assert.match(result.err, /x\?\[2J: bad\?evil/);
  });

  test("a reply with the wrong id or a redirect is refused", async () => {
    reset();
    hooks.beforeHttp = message => ({ status: 200, body: { jsonrpc: "2.0", id: message.id + 1, result: {} } });
    let dir = project(site.endpoint, { "a.md": post("A") });
    let result = await run(dir, ["push"]);
    assert.equal(result.code, EXIT.failed);
    assert.match(result.err, /unexpected response/);

    reset();
    hooks.beforeHttp = () => ({ status: 307, body: {}, headers: { location: "https://elsewhere.example/mcp" } });
    dir = project(site.endpoint, { "a.md": post("A") });
    result = await run(dir, ["push"]);
    assert.equal(result.code, EXIT.failed);
    assert.match(result.err, /could not reach/);
  });

  test("publish records the version it sent and does not ask again while approval waits", async () => {
    reset();
    const dir = project(site.endpoint, { "a.md": post("A") });
    assert.equal((await run(dir, ["push"])).code, EXIT.ok);
    writeFileSync(path.join(dir, "src/content/posts/a.md"), post("A", "Newer."));
    hooks.publication = () => ({ disposition: "requires-approval", approvalRequestId: "019b0000-0000-7000-8000-00000000a002" });
    assert.equal((await run(dir, ["publish", "src/content/posts/a.md"])).code, EXIT.ok);
    assert.equal(state(dir).posts["a.md"].version, 2);
    site.calls.length = 0;
    const result = await run(dir, ["publish", "--all"]);
    assert.equal(result.code, EXIT.ok);
    assert.deepEqual(site.calls, []);
    assert.match(result.out, /still waiting for approval a\.md/);
    assert.equal((await run(dir, ["push"])).code, EXIT.ok);
    assert.deepEqual(site.calls, []);
  });

  for (const [name, frontmatter, field, expected] of [
    ["tag", "tagIds: [019b0000-0000-7000-8000-000000000d01]\n", "tagIds", ["019b0000-0000-7000-8000-000000000d01"]],
    ["category", "categoryIds: [019b0000-0000-7000-8000-000000000c01]\n", "categoryIds", ["019b0000-0000-7000-8000-000000000c01"]],
    ["locale", "locale: de\n", "locale", "de"],
  ]) {
    test(`a ${name} change is pushed as a new version`, async () => {
      reset();
      const dir = project(site.endpoint, { "a.md": post("A") });
      assert.equal((await run(dir, ["push"])).code, EXIT.ok);
      writeFileSync(path.join(dir, "src/content/posts/a.md"), post("A", "Some text.", frontmatter));
      const result = await run(dir, ["push"]);
      assert.equal(result.code, EXIT.ok, result.err);
      assert.equal(site.calls.at(-1).name, "core__save_post");
      assert.deepEqual(site.calls.at(-1).args[field], expected);
      assert.equal(state(dir).posts["a.md"].version, 2);
      assert.equal([...site.posts.values()][0].version, 2);
    });
  }

  test("a changed postType is refused for an existing Post", async () => {
    reset();
    const dir = project(site.endpoint, { "a.md": post("A") });
    assert.equal((await run(dir, ["push"])).code, EXIT.ok);
    writeFileSync(path.join(dir, "src/content/posts/a.md"), post("A", "Some text.", "postType: page\n"));
    const result = await run(dir, ["push"]);
    assert.equal(result.code, EXIT.failed);
    assert.match(result.err, /postType changed from article to page/);
  });

  test("a second run at the same time is refused", async () => {
    reset();
    const dir = project(site.endpoint, { "a.md": post("A") });
    mkdirSync(path.join(dir, ".wpx-astro"));
    writeFileSync(path.join(dir, ".wpx-astro/lock"), `${process.pid}@${hostname()}\n`);
    const result = await run(dir, ["push"]);
    assert.equal(result.code, EXIT.usage);
    assert.match(result.err, /another wpx-astro run is using this project/);
    assert.deepEqual(site.calls, []);
  });

  test("an entry that is not UTF-8 or is larger than 1 MiB is refused, and the others are still checked", async () => {
    const dir = project("https://site.example/mcp", { "good.md": post("Good") });
    writeFileSync(path.join(dir, "src/content/posts/latin1.md"), Buffer.from([0x2d, 0x2d, 0x2d, 0x0a, 0x74, 0x69, 0x74, 0x6c, 0x65, 0x3a, 0x20, 0xe9, 0x0a]));
    writeFileSync(path.join(dir, "src/content/posts/big.md"), post("Big", "x".repeat(1024 * 1024)));
    const result = await run(dir, ["check"], { fetch: noNetwork });
    assert.equal(result.code, EXIT.usage);
    assert.match(result.err, /latin1\.md: is not valid UTF-8/);
    assert.match(result.err, /big\.md: is larger than 1048576 bytes/);
    assert.doesNotMatch(result.err, /good\.md/);
  });

  test("naming the same entry twice publishes it once", async () => {
    reset();
    // With approval pending, naming the entry again would ask again, so a
    // second call here would mean the names were not deduplicated.
    hooks.publication = () => ({ disposition: "requires-approval" });
    const dir = project(site.endpoint, { "a.md": post("A") });
    const result = await run(dir, ["publish", "a.md", "src/content/posts/a.md", "a.md"]);
    assert.equal(result.code, EXIT.ok, result.err);
    assert.equal(site.calls.length, 1);
  });

  test("a damaged pending entry is refused", async () => {
    const good = { tool: "core__create_post", idempotencyKey: "wpx-astro.0123456789abcdef", digest: "A".repeat(43), postType: "article", args: { siteId: SITE_ID } };
    for (const [name, pending, expected] of [
      ["unknown tool", { "a.md": { ...good, tool: "core__delete_post" } }, /invalid pending entry for "a\.md"/],
      ["short key", { "a.md": { ...good, idempotencyKey: "short" } }, /invalid pending entry/],
      ["other Site", { "a.md": { ...good, args: { siteId: "019b0000-0000-7000-8000-000000000999" } } }, /invalid pending entry/],
      ["array", [good], /invalid pending list/],
      ["save without a Post id", { "a.md": { ...good, tool: "core__save_post", args: { siteId: SITE_ID, expectedVersion: 1 } } }, /invalid pending entry/],
      ["save with a bad Post id", { "a.md": { ...good, tool: "core__save_post", args: { siteId: SITE_ID, postId: "x", expectedVersion: 1 } } }, /invalid pending entry/],
      ["publish without a version", { "a.md": { ...good, tool: "core__publish_post", args: { siteId: SITE_ID, postId: "019b0000-0000-7000-8000-0000000000a1" } } }, /invalid pending entry/],
    ]) {
      reset();
      const dir = project(site.endpoint, { "a.md": post("A") });
      mkdirSync(path.join(dir, ".wpx-astro"));
      writeFileSync(path.join(dir, ".wpx-astro/state.json"), JSON.stringify({ format: "wpx-astro.state.v1", origin: new URL(site.endpoint).origin, siteId: SITE_ID, posts: {}, pending }));
      const result = await run(dir, ["push"]);
      assert.equal(result.code, EXIT.usage, name);
      assert.match(result.err, expected, name);
      assert.deepEqual(site.calls, [], name);
    }
  });

  test("a resend that fails stops the entry before anything new is sent", async () => {
    reset();
    const dir = project(site.endpoint, { "a.md": post("A") });
    assert.equal((await run(dir, ["push"])).code, EXIT.ok);
    writeFileSync(path.join(dir, "src/content/posts/a.md"), post("A", "Two."));
    hooks.beforeHttp = () => ({ status: 502, body: {} });
    assert.equal((await run(dir, ["push"])).code, EXIT.failed);
    hooks.beforeHttp = undefined;
    site.posts.delete(state(dir).posts["a.md"].postId);
    writeFileSync(path.join(dir, "src/content/posts/a.md"), post("A", "Three."));
    site.calls.length = 0;
    const result = await run(dir, ["push"]);
    assert.equal(result.code, EXIT.failed);
    assert.deepEqual(site.calls.map(call => call.name), ["core__save_post"]);
  });

  test("a pending publish is not resent once the entry is a draft", async () => {
    reset();
    const dir = project(site.endpoint, { "a.md": post("A") });
    hooks.beforeHttp = () => ({ status: 502, body: {} });
    assert.equal((await run(dir, ["publish", "a.md"])).code, EXIT.failed);
    hooks.beforeHttp = undefined;
    writeFileSync(path.join(dir, "src/content/posts/a.md"), post("A", "Some text.", "draft: true\n"));
    site.calls.length = 0;
    let result = await run(dir, ["push"]);
    assert.equal(result.code, EXIT.failed);
    assert.deepEqual(site.calls, []);
    assert.match(result.err, /entry is now draft: true, so it was not sent again/);
    result = await run(dir, ["publish", "--all"]);
    assert.match(result.err, /note: a\.md: a core__publish_post for this entry never got an answer/);
  });

  test("a pending save settled after its record was removed keeps the Post id", async () => {
    reset();
    const dir = project(site.endpoint, { "a.md": post("A") });
    assert.equal((await run(dir, ["push"])).code, EXIT.ok);
    const postId = state(dir).posts["a.md"].postId;
    writeFileSync(path.join(dir, "src/content/posts/a.md"), post("A", "Two."));
    hooks.beforeHttp = () => ({ status: 502, body: {} });
    assert.equal((await run(dir, ["push"])).code, EXIT.failed);
    hooks.beforeHttp = undefined;
    const saved = state(dir);
    assert.equal(saved.pending["a.md"].tool, "core__save_post");
    delete saved.posts["a.md"];
    writeFileSync(path.join(dir, ".wpx-astro/state.json"), JSON.stringify(saved));
    let result = await run(dir, ["push"]);
    assert.equal(result.code, EXIT.ok, result.err);
    assert.deepEqual({ postId: state(dir).posts["a.md"].postId, version: state(dir).posts["a.md"].version }, { postId, version: 2 });
    // The state it wrote loads again.
    result = await run(dir, ["push"]);
    assert.equal(result.code, EXIT.ok, result.err);
  });

  test("a pending entry's name is printed without control characters", async () => {
    reset();
    const dir = project(site.endpoint, { "a.md": post("A") });
    const name = "gone\u001b[2J.md";
    const good = { tool: "core__create_post", args: { siteId: SITE_ID }, idempotencyKey: "k".repeat(32), digest: "A".repeat(43), postType: "article" };
    mkdirSync(path.join(dir, ".wpx-astro"), { mode: 0o700 });
    writeFileSync(path.join(dir, ".wpx-astro/state.json"), JSON.stringify({ format: "wpx-astro.state.v1", origin: new URL(site.endpoint).origin, siteId: SITE_ID, posts: {}, pending: { [name]: good } }), { mode: 0o600 });
    const result = await run(dir, ["push"]);
    assert.match(result.err, /note: gone\?\[2J\.md: a request for this entry never got an answer/);
    assert.doesNotMatch(result.err, /\u001b/);
  });

  test("an entry whose file is gone but whose request is pending is reported", async () => {
    reset();
    const dir = project(site.endpoint, { "a.md": post("A"), "b.md": post("B") });
    hooks.beforeHttp = () => ({ status: 502, body: {} });
    assert.equal((await run(dir, ["push"])).code, EXIT.failed);
    hooks.beforeHttp = undefined;
    rmSync(path.join(dir, "src/content/posts/a.md"));
    const result = await run(dir, ["push"]);
    assert.match(result.err, /note: a\.md: a request for this entry never got an answer; restore the file/);
  });

  test("naming a file asks for approval again", async () => {
    reset();
    const dir = project(site.endpoint, { "a.md": post("A") });
    hooks.publication = () => ({ disposition: "requires-approval", approvalRequestId: "not-an-id" });
    assert.equal((await run(dir, ["publish", "a.md"])).code, EXIT.ok);
    assert.equal(state(dir).posts["a.md"].published.approvalRequestId, undefined);
    site.calls.length = 0;
    assert.equal((await run(dir, ["publish", "a.md"])).code, EXIT.ok);
    assert.equal(site.calls.length, 1);
  });

  test("answers that do not fit the request are not saved", async () => {
    const answers = [
      ["create with version 0", () => ({ content: [], structuredContent: { resultType: "completed", correlationId: "x", postId: "019b0000-0000-7000-8000-00000000b001", version: 0, links: [] } })],
      ["publish for another Post", (name, args) => name === "core__publish_post" ? { content: [], structuredContent: { resultType: "completed", correlationId: "x", result: { postId: "019b0000-0000-7000-8000-00000000b002", version: 2, slug: "a", publication: { disposition: "allow" } }, links: {} } } : undefined],
      ["publish without a disposition", (name, args) => name === "core__publish_post" ? { content: [], structuredContent: { resultType: "completed", correlationId: "x", result: { postId: args.postId, version: 2, slug: "a", publication: {} }, links: {} } } : undefined],
      ["save for another Post", (name) => name === "core__save_post" ? { content: [], structuredContent: { resultType: "completed", correlationId: "x", post: { disposition: "updated", postId: "019b0000-0000-7000-8000-00000000b003", version: 2 }, links: {} } } : undefined],
    ];
    for (const [name, answer] of answers) {
      reset();
      const dir = project(site.endpoint, { "a.md": post("A") });
      if (name !== "create with version 0") assert.equal((await run(dir, ["push"])).code, EXIT.ok);
      writeFileSync(path.join(dir, "src/content/posts/a.md"), post("A", "Edited."));
      const before = name === "create with version 0" ? "{}" : JSON.stringify(state(dir).posts);
      hooks.beforeTool = answer;
      const result = await run(dir, [name.startsWith("publish") ? "publish" : "push", ...(name.startsWith("publish") ? ["a.md"] : [])]);
      assert.equal(result.code, EXIT.failed, name);
      assert.match(result.err, /missing its Post id or version/, name);
      assert.equal(JSON.stringify(state(dir).posts), before, name);
    }
  });

  test("printed Site text is cut and cleaned", async () => {
    reset();
    hooks.publication = () => ({ disposition: "deny", reasonCodes: ["r\u001b1", "x".repeat(400)] });
    const dir = project(site.endpoint, { "a.md": post("A") });
    const result = await run(dir, ["publish", "a.md"]);
    assert.match(result.err, /policy: r\?1, x{300}$/m);
  });

  test("a stale lock from a finished run is taken over", async () => {
    reset();
    const dir = project(site.endpoint, { "a.md": post("A") });
    mkdirSync(path.join(dir, ".wpx-astro"));
    writeFileSync(path.join(dir, ".wpx-astro/lock"), `999999999@${hostname()}\n`);
    const result = await run(dir, ["push"]);
    assert.equal(result.code, EXIT.ok, result.err);
    assert.equal(existsSync(path.join(dir, ".wpx-astro/lock")), false);
  });

  test("an endpoint that is not a usable URL is a usage error, even for check", async () => {
    for (const [endpoint, message] of [
      ["not a url", /is not a valid URL/],
      ["https://@site.example/mcp", /must not contain credentials/],
      ["https://site.example/mcp#x", /must not contain a fragment/],
      ["ftp://site.example/mcp", /must use https/],
    ]) {
      const dir = project(endpoint, { "a.md": post("A") });
      for (const command of ["check", "push"]) {
        const result = await run(dir, [command], { fetch: noNetwork });
        assert.equal(result.code, EXIT.usage, `${endpoint} ${command}`);
        assert.match(result.err, message);
      }
    }
  });

  test("a content directory whose name only starts with two dots is inside the project", async () => {
    const dir = project("https://site.example/mcp", {}, { contentDir: "..posts" });
    mkdirSync(path.join(dir, "..posts"));
    writeFileSync(path.join(dir, "..posts/a.md"), post("A"));
    const result = await run(dir, ["check"], { fetch: noNetwork });
    assert.equal(result.code, EXIT.ok, result.err);
  });

  test("refuses plain http to anything but localhost", async () => {
    const dir = project("http://site.example/mcp", { "a.md": post("A") });
    const result = await run(dir, ["push"], { fetch: noNetwork });
    assert.equal(result.code, EXIT.usage);
    assert.match(result.err, /must use https/);
    const withUser = project("https://user:pw@site.example/mcp", { "a.md": post("A") });
    const second = await run(withUser, ["push"], { fetch: noNetwork });
    assert.equal(second.code, EXIT.usage);
    assert.match(second.err, /must not contain credentials/);
  });

  test("refuses a content directory that links outside the project", { skip: process.platform === "win32" ? "making a symbolic link needs extra rights on Windows" : false }, async () => {
    const dir = project("https://site.example/mcp", {}, { contentDir: "linked" });
    const outside = mkdtempSync(path.join(scratch, "outside-"));
    symlinkSync(outside, path.join(dir, "linked"));
    const result = await run(dir, ["check"], { fetch: noNetwork });
    assert.equal(result.code, EXIT.usage);
    assert.match(result.err, /also after following links/);
  });
});
