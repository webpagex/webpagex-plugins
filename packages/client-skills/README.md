# wpx-client-skills

Zero-credential offline verifier, source validator, and reference Client Skill
bundles for WebpageX (ADR-0055, ADR-0059).

Skills are immutable instruction bundles interpreted outside WebpageX by an
Agent host. A Skill grants no Roles, Capabilities, Scopes, Application
Passwords, secrets, or server-side workflow tasks, and WebpageX never executes
Skills on the server.

## What this package includes

- **Offline bundle verifier (`wpx-verify-skill`, `src/verify-skill-bundle.mjs`):**
  - Verifies signed `ADR-0054` catalog freshness (`trust-root`, `snapshot`,
    `index`, `advisories`), non-revocation, advisory status, detached DSSE
    Ed25519 signature over canonical JSON (`wpx.dsse-ed25519-jcs.v1`), BagIt 1.0
    SHA-512 custody (rejecting traversal, symlinks, hardlinks, executable bits,
    writable modes, NFC/case collisions, and unlisted entries), closed `data/skill.json`
    schema compliance, and all compatibility axes (`pcv`, `clientHost`,
    `mcpProfile`, `requiredAbilities`, `bundleFormat`, `signatureProfile`).
  - Performs zero network calls and accepts zero CMS credentials, session
    cookies, or Application Passwords.
- **Skill source validator (`wpx-validate-skill-source`, `src/validate-skill-source.mjs`):**
  - Validates un-packed Skill source directories against `SKILL_BUNDLE_LIMITS`,
    closed `skill.json` manifest rules, instructions/regression-fixture presence,
    strict UTF-8 encoding, filesystem custody invariants, and private-key / token /
    credential leakage checks prior to core catalog packing and signing.
- **Reference Skill bundles (`skills/`):**
  - `skills/editorial-publish-workflow`: governed MCP Post authoring, optimistic
    concurrency (`expectedVersion`), explicit generation disclosure (`FR-COMPLY-001`),
    and human approval handoff (`FR-GOV-007`).
  - `skills/astro-content-sync`: local `wpx-astro check` -> `push` -> `publish`
    workflow with custody `--password-file` guidance and idempotency recovery.
- **Pinned contract schemas (`schemas/`):**
  - Byte-identical copies of `schemas/pcv.v1.json` and the six `schemas/ecosystem/v1/`
    catalog/skill JSON Schemas.

## Usage

### `wpx-validate-skill-source`

Validate all bundled Skill source directories or a custom source directory:

```sh
node packages/client-skills/src/validate-skill-source.mjs --all [--json]
node packages/client-skills/src/validate-skill-source.mjs --source-dir <dir> [--json]
node packages/client-skills/src/validate-skill-source.mjs --help
```

- Flags: `--source-dir <dir>` or `--all` (mutually exclusive), optional `--json`, `--help` / `-h`.
- Exit status: `0` on success, `1` on validation failure, `2` on invalid arguments/usage.
- Output: emits success (`SKILL_SOURCE_OK ...` or `{"ok":true,"validated":[...]}`) to `stdout`, and failures/usage errors (`SKILL_SOURCE_FAILED <code>` or `{"ok":false,"code":...}`) to `stderr`.
- Custody requirements (stricter than WebpageX core's `pack-skill-bundle`, which checks file custody via `readCustodyFile` and allows sticky parent directories without checking directory owners or modes): on Linux/macOS, source directories and files must be owned by the current user, free of symlinks (including symlinked ancestor paths such as `/tmp` on macOS — pass the `realpath`), non-executable, single-link, and not group- or world-writable. Under `umask 002` (common on Ubuntu/Debian user-private-group checkouts, which creates `0775`/`0664` modes), clear group write bits before validating a checkout directly:

```sh
chmod -R go-w packages/client-skills/skills
```

### `wpx-verify-skill`

Verify a packed `wpx.skill-bundle.v1` BagIt bundle offline against a signed
catalog and host target JSON:

```sh
node packages/client-skills/src/verify-skill-bundle.mjs \
  --catalog-dir <dir> \
  --bundle-dir <dir> \
  --trust-anchor <file> \
  --skill-id <namespace/slug> \
  --skill-version <semver> \
  --target <file> \
  [--unpack-dir <dir>] \
  [--now <YYYY-MM-DDTHH:MM:SSZ>] \
  [--allow-advisory-warnings]
```

- Flags: six required value flags above plus optional `--unpack-dir <dir>`, `--now <instant>`, and `--allow-advisory-warnings` (`--help` and `--json` are not accepted; JSON is always emitted). Unknown or credential flags (`--password-file`, `--signing-key`) are refused fail-closed.
- Exit status: `0` on success, `1` on any verification, input, or CLI argument failure.
- Output: always emits one JSON line (`{"ok":true,"verified":...}` or `{"ok":false,"code":...}`) to `stdout`.

### Library usage

This package is marked `"private": true` and is not published to npm yet. From a checkout of this repository:

```js
import { verifySkillBundleDirectory } from "wpx-client-skills";
import { validateSkillSourceDirectory } from "wpx-client-skills/validate-source";
```

## Where the vendored code comes from

The ten files listed in `UPSTREAM.json` (`src/verify-skill-bundle.mjs`,
`src/lib/skill-bundle-verify.mjs`, `src/lib/wpx-contracts.mjs`, and seven JSON
Schemas under `schemas/`) are byte-identical copies from WebpageX core. Catalog
signing and bundle packing remain in WebpageX core and are intentionally not
shipped here.

Update vendored files in WebpageX core first, then sync them here, refresh
`UPSTREAM.json`, and run `node scripts/check-upstream.mjs --core <core-checkout>`
from the repository root to verify zero drift.
