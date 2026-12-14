import assert from "node:assert/strict";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, before, describe, test } from "node:test";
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

  test("refuses a symbolic link in the collection", async () => {
    const dir = project("https://site.example/mcp", { "a.md": post("A") });
    writeFileSync(path.join(dir, "outside.md"), post("Outside"));
    symlinkSync(path.join(dir, "outside.md"), path.join(dir, "src/content/posts/linked.md"));
    const result = await run(dir, ["check"], { fetch: noNetwork });
    assert.equal(result.code, EXIT.usage);
    assert.match(result.err, /linked\.md: symbolic links are not followed/);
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

  test("a refused credential stops the run and writes no state", async () => {
    reset();
    const dir = project(site.endpoint, { "a.md": post("A") });
    const result = await run(dir, ["push"], { env: { WPX_AGENT_APPLICATION_PASSWORD: `v1.019b0000-0000-7000-8000-0000000000bb.${"B".repeat(43)}` } });
    assert.equal(result.code, EXIT.auth);
    assert.match(result.err, /Application Password was not accepted/);
    assert.deepEqual(state(dir).posts, {});
    assert.equal(state(dir).pending, undefined);
  });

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
    hooks.beforeTool = () => ({ content: [{ type: "text", text: JSON.stringify({ resultType: "failed", code: "outcome_unconfirmed", message: "Could not confirm.", retryDisposition: "retry_same_input" }) }], isError: true });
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
    assert.equal(state(dir).pending, undefined);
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

  test("a tag change is pushed", async () => {
    reset();
    const dir = project(site.endpoint, { "a.md": post("A") });
    assert.equal((await run(dir, ["push"])).code, EXIT.ok);
    writeFileSync(path.join(dir, "src/content/posts/a.md"), post("A", "Some text.", "tagIds: [019b0000-0000-7000-8000-000000000d01]\n"));
    const result = await run(dir, ["push"]);
    assert.equal(result.code, EXIT.ok);
    assert.deepEqual(site.calls.at(-1).args.tagIds, ["019b0000-0000-7000-8000-000000000d01"]);
  });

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
    writeFileSync(path.join(dir, ".wpx-astro/lock"), "1\n");
    const result = await run(dir, ["push"]);
    assert.equal(result.code, EXIT.usage);
    assert.match(result.err, /another wpx-astro run is using this project/);
    assert.deepEqual(site.calls, []);
  });

  test("a damaged pending entry is refused", async () => {
    reset();
    const dir = project(site.endpoint, { "a.md": post("A") });
    mkdirSync(path.join(dir, ".wpx-astro"));
    writeFileSync(path.join(dir, ".wpx-astro/state.json"), JSON.stringify({ format: "wpx-astro.state.v1", origin: new URL(site.endpoint).origin, siteId: SITE_ID, posts: {}, pending: { "a.md": { tool: "core__delete_post", idempotencyKey: "wpx-astro.0123456789abcdef", digest: "A".repeat(43), postType: "article", args: { siteId: SITE_ID } } } }));
    const result = await run(dir, ["push"]);
    assert.equal(result.code, EXIT.usage);
    assert.match(result.err, /invalid pending entry for "a\.md"/);
    assert.deepEqual(site.calls, []);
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

  test("refuses a content directory that links outside the project", async () => {
    const dir = project("https://site.example/mcp", {}, { contentDir: "linked" });
    const outside = mkdtempSync(path.join(scratch, "outside-"));
    symlinkSync(outside, path.join(dir, "linked"));
    const result = await run(dir, ["check"], { fetch: noNetwork });
    assert.equal(result.code, EXIT.usage);
    assert.match(result.err, /also after following links/);
  });
});
