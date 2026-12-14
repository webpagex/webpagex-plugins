# webpagex-plugins

Open-source tools that work with WebpageX from the outside (ADR-0059 D1).
Packages here go through WebpageX's documented public contracts only:

- PCV 1.0.0 public projections;
- MCP at `/mcp`, authenticated with an Agent Application Password;
- the Site export BagIt 1.0 format (ADR-0049).

Their shipped code imports nothing from WebpageX core (`apps/webpagex`,
`apps/control-plane`). Where a package carries a copy of a core file or schema,
it pins that copy with a sha-256 lock and a drift check against core.

One kind of script is a development-only exception: a fixture generator, such
as `packages/bagit-verify/scripts/generate-fixture.mjs`, loads core's own code
from a local core checkout that you name, so a test fixture is exactly what
core produces. It is never shipped in a package, and no core code is copied
into this repository.

## Planned packages

- `packages/bagit-verify`: offline, zero-credential verifier for Site export
  bags.
- `packages/astro-builder` (`wpx-astro`): push an Astro content collection's
  Markdown to a WebpageX Site as Posts through MCP, and ask the Site to publish
  them. Reading Posts back comes next.
- `packages/client-skills` (`wpx-client-skills`): offline, zero-credential Client
  Skill bundle verifier (`wpx-verify-skill`), source validator
  (`wpx-validate-skill-source`), pinned contracts, and reference Skill
  bundles (ADR-0055).

## Working here

- Node.js 22.18 or later; tests run with `node --test`.
- Every change after this first commit goes through a pull request and a
  cross-review by the other developer before it merges.

Licensed under the Apache License, Version 2.0. See `LICENSE`.
