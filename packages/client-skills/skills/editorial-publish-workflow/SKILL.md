# Governed Editorial Publish Workflow

Follow this procedure when authoring and publishing a WebpageX Post through MCP (`/mcp`):

1. **Confirm Site identity and capabilities**
   - Call `core/get-site` to inspect the target `siteId`, `title`, and declared `postTypes`.
   - Check discovered MCP tools before attempting mutations. A Skill grants no Roles, Capabilities, or Scopes; only abilities permitted to your current Agent Application Password are exposed.

2. **Prepare compliant Post content**
   - Always declare explicit `generation` metadata (`human`, `ai_assisted`, `ai_generated`, or `unknown`) on every created or saved Post (`FR-COMPLY-001`). Never omit or down-classify AI participation.
   - Author structured blocks in `webpagex.blocks.v1` format (`core/paragraph`, `core/heading`, `core/list`, `core/quote`, `core/code`, `core/image`, etc.) with clean UTF-8 text and valid `https://` links.
   - Check existing drafts or slugs via `core/list-posts` before calling `core/create-post`.

3. **Save with optimistic concurrency and idempotency**
   - Generate a distinct idempotency key per logical mutation attempt.
   - Re-read current `version` before calling `core/save-post`, passing `expectedVersion` so conflicting concurrent edits fail cleanly (`conflict`) instead of overwriting work.
   - If a transport error or `outcome_unconfirmed` response occurs, query the Post state before inventing a new idempotency key.

4. **Submit for publication and respect server governance**
   - Call `core/publish-post` only after validating draft content.
   - Inspect `publication.disposition`:
     - `allow`: the publication workflow proceeds automatically.
     - `requires-approval`: stop and hand off to a human reviewer with the returned `approvalRequestId`. Under `FR-GOV-007`, the authoring Agent cannot approve its own publication request.
     - `deny` / `legal_hold_active` / `site_quota_exceeded`: stop mutating and surface `reasonCodes` or refusal code to the operator without retrying destructively.
