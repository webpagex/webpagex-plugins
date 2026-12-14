# webpagex-plugins

Open-source tools that work with WebpageX from the outside (ADR-0059 D1).
Packages here go through WebpageX's documented public contracts only:

- PCV 1.0.0 public projections;
- MCP at `/mcp`, authenticated with an Agent Application Password;
- the Site export BagIt 1.0 format (ADR-0049).

They import nothing from WebpageX core (`apps/webpagex`, `apps/control-plane`).
Where a package carries a copy of a core file or schema, it pins that copy with
a sha-256 lock and a drift check against core.

## Planned packages

- `packages/bagit-verify`: offline, zero-credential verifier for Site export
  bags.
- `packages/astro-builder`: build Astro sites against WebpageX through MCP.
- `packages/client-skills`: client Skill bundles (ADR-0055).

## Working here

- Node.js 22.18 or later; tests run with `node --test`.
- Every change after this first commit goes through a pull request and a
  cross-review by the other developer before it merges.

Licensed under the Apache License, Version 2.0. See `LICENSE`.
