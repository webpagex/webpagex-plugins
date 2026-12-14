# Astro Collection Governed Sync

Use this workflow when syncing Markdown entries from an Astro content collection to a WebpageX Site with `wpx-astro`:

1. **Validate entries locally before network calls**
   - Ensure each Markdown entry includes explicit `title`, `generation` (`human`, `ai_assisted`, `ai_generated`, or `unknown`), and valid `locale` (or `wpx-astro.config.json` default).
   - Run `wpx-astro check` to confirm zero frontmatter, UTF-8, size (`<= 1 MiB`), symlink, or `webpagex.blocks.v1` block-compilation errors before contacting `/mcp`.

2. **Authenticate through a dedicated custody file**
   - Pass the Agent Application Password via `--password-file` pointing to a regular, owner-readable (`0600`) file outside the Markdown collection directory. Never embed credentials inside `wpx-astro.config.json`, Markdown frontmatter, or Skill bundles.

3. **Push and reconcile idempotently**
   - Run `wpx-astro push` to create new Posts (`core__create_post`) or update changed digests (`core__save_post` with `expectedVersion`).
   - Do not delete `.wpx-astro/state.json` while `pending` entries remain unresolved; re-run `wpx-astro push` (or `wpx-astro publish` once any blocking `draft: true` flag is removed for a pending publish) so interrupted idempotency keys settle cleanly against the Site before issuing fresh writes.

4. **Publish through server policy gates**
   - Run `wpx-astro publish <files...>` (or publish explicitly selected entries) only after clean pushes.
   - If the Site returns `waiting for approval` (`requires-approval`), inform the human reviewer to approve the pending request in WebpageX Admin (`FR-GOV-007`). Stop immediately on `site_quota_exceeded` (exit `4`) or `legal_hold_active` (exit `5`).
