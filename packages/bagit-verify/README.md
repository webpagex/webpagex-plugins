# wpx-bagit-verify

Offline verifier for WebpageX Site export BagIt archives (ADR-0059 D1 and D3).
It needs no credentials, no network and no WebpageX installation: it reads a
bag directory and either confirms it or names what is wrong.

## What it checks

- **Layout:** only the files and directories a Site export may hold, with no
  symbolic links, hard links, devices or case-colliding names, and nothing over
  the read budgets.
- **Outer BagIt checksums:** `bagit.txt`, `bag-info.txt` (including
  Payload-Oxum), `manifest-sha512.txt` and `tagmanifest-sha512.txt`, each
  listing exactly the files present.
- **Inventory:** the manifest names the inventory version this verifier knows
  and lists every exported record set, in order, with the right row counts. No
  table excluded from exports (credentials, idempotency, jobs and the like) is
  present or listed.
- **Inner digests:** each Media item's bytes against its SHA-256 and the Media
  records, and each revision's `wpx.revision-public-content.v1` and
  `wpx.revision-evidence.v1` DigestRefs over RFC 8785 canonical JSON. A
  tamperer who recomputes only the outer manifests is still caught here.
- **Redaction provenance:** every `wpx.redacted-tombstone.v1` revision and
  `wpx.redacted-audit-snapshot.v1` audit snapshot has its `redaction_records`
  row, and no unredacted revision contradicts one.
- **Sync marker:** if present, `sync-complete.json` agrees with the bag.

## What it does not prove

- **Who made the bag.** The checksums prove the bag is intact and consistent
  with itself, not that WebpageX wrote it. Someone who rewrites a record and
  recomputes every digest that covers it produces a bag that verifies. Keep
  the `sync-complete.json` digest, or the bag itself, somewhere the bag's
  holder cannot change.
- **Every record's content.** Inner digests cover Media bytes and revisions.
  Other records, such as a Post's current title, are covered only by the
  outer checksums.
- **Bags from other inventory versions.** A bag written under another
  inventory version is refused, not read.

## Usage

```
wpx-bagit-verify --bag-dir <path> [--json]
```

Exit status is 0 for a good bag, 1 for a bag that fails, and 2 for bad
arguments. With `--json` the result or the failure (`code`, `detail`, `path`)
is printed as one JSON line.

From code:

```js
import { verifySiteBagDirectory } from "wpx-bagit-verify";

const result = verifySiteBagDirectory("/path/to/site-export-<id>");
```

It throws an error with a `code` property when the bag fails.

The package is not published to npm yet. Until it is, run
`node packages/bagit-verify/src/verify-site-bag.mjs` from a checkout of this
repository.

## Where the code comes from

`src/verify-site-bag.mjs` is a byte-identical copy of core's
`scripts/ecosystem/verify-site-bag.mjs`. `UPSTREAM.json` records the core
commit, the file's sha-256 and the fixture's digest. Fix the verifier in core
first, then copy it here and update `UPSTREAM.json`.
`npm run check:upstream -- --core <checkout>` at the repository root shows
when the two have drifted apart, including whether core's writer still
produces the fixture.

`test/fixtures/rich-sample` is a bag that core's own writer produced. It holds
sample data only. `scripts/generate-fixture.mjs <core-checkout> <output-dir>`
regenerates it by importing core's `tests/fixtures/site-export/rich-sample-bag.mjs`
from that checkout; no core code is copied here. Core pins the bag's bytes in
its own tests, so the output is deterministic.

Node.js 22.18 or later.
