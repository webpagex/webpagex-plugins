// Keeps the fake Site honest: its answers must have the shape core's output
// schemas give them (schemas/abilities/core/{create,save,publish}-post/v1 and
// schemas/common/v1/resource-link), checked here by hand because this
// package installs no schema validator. If core's schemas change, change both.

import assert from "node:assert/strict";
import { after, before, test } from "node:test";

import { createMcpClient } from "../src/mcp-client.mjs";
import { PASSWORD, SITE_ID, startFakeSite } from "./fake-mcp-server.mjs";

const UUIDV7 = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";
const RESOURCE_URI = new RegExp(`^webpagex://sites/${UUID}(?:/post-types/[a-z0-9]+(?:-[a-z0-9]+)*|(?:/[a-z]+(?:-[a-z]+)*/${UUID}){0,2})$`);
const DIGEST_REF = { profile: "x", algorithm: "sha-256", digest: "A".repeat(43) };

let site;
let decision = { disposition: "allow" };
let client;
let key = 0;

before(async () => {
  site = await startFakeSite({ publication: () => decision });
  client = createMcpClient({ endpoint: site.endpoint, presentation: PASSWORD });
});
after(() => site.close());

const body = title => ({ title, blocks: [{ type: "core/paragraph", version: 1, content: [{ type: "text", value: "x" }] }] });
const call = (tool, args) => {
  key += 1;
  return client.callTool(tool, { siteId: SITE_ID, idempotencyKey: `contract-test-key-${key}`, ...args });
};
const keys = value => Object.keys(value).sort();

function assertLinkUris(links) {
  for (const uri of Object.values(links)) assert.match(uri, RESOURCE_URI);
}

test("create-post answers with version 1 and self and post-type resource links", async () => {
  const created = await call("core__create_post", { postType: "article", locale: "en", body: body("A"), categoryIds: [], tagIds: [] });
  assert.deepEqual(keys(created), ["correlationId", "links", "postId", "resultType", "version"]);
  assert.equal(created.resultType, "completed");
  assert.match(created.correlationId, UUIDV7);
  assert.match(created.postId, UUIDV7);
  assert.equal(created.version, 1);
  assert.deepEqual(created.links.map(link => link.rel), ["self", "post-type"]);
  for (const link of created.links) {
    assert.deepEqual(keys(link), ["rel", "uri"]);
    assert.match(link.uri, RESOURCE_URI);
  }
});

test("save-post answers with the Post's disposition and version and a self link", async () => {
  const created = await call("core__create_post", { postType: "article", locale: "en", body: body("A"), categoryIds: [], tagIds: [] });
  const saved = await call("core__save_post", { postId: created.postId, expectedVersion: 1, postType: "article", locale: "en", body: body("A"), categoryIds: [], tagIds: ["019b0000-0000-7000-8000-000000000d01"] });
  assert.deepEqual(keys(saved), ["correlationId", "links", "post", "resultType"]);
  assert.deepEqual(saved.post, { disposition: "updated", postId: created.postId, version: 2 });
  assert.deepEqual(keys(saved.links), ["self"]);
  assertLinkUris(saved.links);
});

for (const [disposition, extra] of [["allow", "intendedPublicationId"], ["requires-approval", "approvalRequestId"]]) {
  test(`publish-post with ${disposition} answers with the Revision it made and the ids core gives`, async () => {
    decision = { disposition };
    const published = await call("core__publish_post", { postType: "article", locale: "en", body: body("P"), categoryIds: [], tagIds: [] });
    assert.deepEqual(keys(published), ["correlationId", "links", "result", "resultType"]);
    const { result } = published;
    assert.deepEqual(keys(result), ["locale", "postId", "publication", "saveDisposition", "slug", "snapshot", "version"]);
    assert.deepEqual(keys(result.snapshot), ["evidenceDigest", "kind", "publicContentDigest", "revisionId", "revisionNumber", "snapshotDisposition", "targetId"]);
    assert.equal(result.snapshot.kind, "revision");
    assert.deepEqual(result.snapshot.publicContentDigest, DIGEST_REF);
    assert.deepEqual(keys(result.publication), [extra, "disposition", "policyDecisionId", "revisionId", "revisionNumber", "snapshotDisposition", "workflowRunId"].sort());
    for (const id of [extra, "policyDecisionId", "revisionId", "workflowRunId"]) assert.match(result.publication[id], UUIDV7);
    assert.equal(result.publication.revisionId, result.snapshot.revisionId);
    assert.deepEqual(keys(published.links), ["post", "revision", "site"]);
    assertLinkUris(published.links);
  });
}

test("publish-post with deny answers with a candidate snapshot, the policy decision and its reasons", async () => {
  decision = { disposition: "deny", reasonCodes: ["policy_blocked"] };
  const published = await call("core__publish_post", { postType: "article", locale: "en", body: body("D"), categoryIds: [], tagIds: [] });
  const { result } = published;
  assert.deepEqual(keys(result.snapshot), ["evidenceDigest", "kind", "publicContentDigest", "targetId"]);
  assert.equal(result.snapshot.kind, "candidate");
  assert.deepEqual(keys(result.publication), ["disposition", "policyDecisionId", "reasonCodes"]);
  assert.deepEqual(keys(published.links), ["post", "site"]);
  assertLinkUris(published.links);
});
