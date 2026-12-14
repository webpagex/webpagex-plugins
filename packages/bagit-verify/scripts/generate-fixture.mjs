// Regenerates test/fixtures/rich-sample from a WebpageX core checkout. It
// imports core's own tests/fixtures/site-export/rich-sample-bag.mjs, which
// writes the bag with core's export writer, so the fixture is exactly what
// core exports. No core code is copied into this repository: the module is
// loaded from the checkout you name, which must be a separate directory, not
// an installed package (Node will not strip types under node_modules). Core
// pins the bag's bytes in its own kernel test, so the output is deterministic.
//
// Usage: node scripts/generate-fixture.mjs <core-checkout> <output-dir>
// The output directory must not exist, be empty, or already hold a bag.

import { chmodSync, cpSync, existsSync, mkdtempSync, readdirSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import process from "node:process";
import { pathToFileURL } from "node:url";

const CORE_FIXTURE = "tests/fixtures/site-export/rich-sample-bag.mjs";

if (process.argv.length !== 4) {
  process.stderr.write("Usage: node scripts/generate-fixture.mjs <core-checkout> <output-dir>\n");
  process.exit(2);
}
const CORE = path.resolve(process.argv[2]);
const OUT = path.resolve(process.argv[3]);
if (!existsSync(path.join(CORE, CORE_FIXTURE))) {
  process.stderr.write(`${CORE} has no ${CORE_FIXTURE}; use a core checkout that includes it\n`);
  process.exit(2);
}
if (existsSync(OUT) && readdirSync(OUT).length > 0 && !existsSync(path.join(OUT, "bagit.txt"))) {
  process.stderr.write(`refusing to replace ${OUT}: it is not empty and holds no bag\n`);
  process.exit(2);
}
const { buildRichSampleBag } = await import(pathToFileURL(path.join(CORE, CORE_FIXTURE)).href);

const dir = realpathSync(mkdtempSync(path.join(tmpdir(), "wpx-fixture-")));
chmodSync(dir, 0o700);
try {
  const bag = await buildRichSampleBag(dir);
  rmSync(OUT, { recursive: true, force: true });
  cpSync(bag, OUT, { recursive: true });
} finally {
  rmSync(dir, { recursive: true, force: true });
}
process.stdout.write(`wrote ${OUT}\n`);
