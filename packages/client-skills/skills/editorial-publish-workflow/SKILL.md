# Governed Editorial Publish Workflow

Follow this procedure when authoring and publishing a WebpageX Post through MCP (`/mcp`):

1. **Confirm Site identity and capabilities**
   - Call MCP tool `core__get_site` (ability `core/get-site`) to inspect the target `siteId`, `title`, and declared `postTypes`.
   - Check discovered MCP tools before attempting mutations. A Skill grants no Roles, Capabilities, or Scopes; only abilities permitted to your current Agent Application Password are exposed (`core/<name>` abilities map to `core__<name_with_underscores>` MCP tools).

2. **Prepare compliant Post content**
   - Always declare explicit `generation` metadata (`human`, `ai_assisted`, `ai_generated`, or `unknown`) on every created or saved Post (`FR-COMPLY-001`). Never omit or down-classify AI participation.
   - Author structured blocks in `webpagex.blocks.v1` format (`core/paragraph`, `core/heading`, `core/list`, `core/quote`, `core/code`, `core/image`, etc.) with clean UTF-8 text and valid `https://` links.
   - Check existing drafts or slugs via `core__list_posts` (ability `core/list-posts`) before calling `core__create_post` (ability `core/create-post`).

3. **Save with optimistic concurrency and idempotency**
   - Generate one idempotency key per logical mutation and reuse that exact same key on any retry of the same mutation (never generate a fresh key when retrying).
   - Re-read current `version` before calling `core__save_post` (ability `core/save-post`), passing `expectedVersion` so conflicting concurrent edits fail cleanly (`conflict`) instead of overwriting work.
   - If a transport error or `outcome_unconfirmed` response occurs, replay with that same idempotency key or query the Post state first before creating any new mutation.

4. **Submit for publication and respect server governance**
   - Call `core__publish_post` (ability `core/publish-post`) only after validating draft content.
   - Inspect `publication.disposition`:
     - `allow`: the publication workflow proceeds automatically.
     - `requires-approval`: stop and hand off to a human reviewer with the returned `approvalRequestId`. Under `FR-GOV-007`, the authoring Agent cannot approve its own publication request.
     - `deny` / `legal_hold_active` / `site_quota_exceeded`: stop mutating and surface `reasonCodes` or refusal code to the operator without retrying destructively.
