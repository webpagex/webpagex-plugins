// One of several processes started by state.test.mjs to race for a project's
// lock. Prints { held, violations } as JSON. Not a test file itself.

import { randomUUID } from "node:crypto";
import { openSync, closeSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { hostname } from "node:os";
import path from "node:path";

import { acquireLock, StateError } from "../src/state.mjs";

const [dir, index] = process.argv.slice(2);
const marker = path.join(dir, "held");
const lock = path.join(dir, ".wpx-astro", "lock");
const violations = [];
let held = 0;
const pause = ms => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

for (let round = 0; round < 40; round += 1) {
  let release;
  for (let tries = 0; release === undefined && tries < 2000; tries += 1) {
    try {
      release = acquireLock(dir);
    } catch (error) {
      if (!(error instanceof StateError) || !/another wpx-astro run/.test(error.message)) throw error;
      pause(Math.random() * 3);
    }
  }
  if (release === undefined) {
    violations.push(`worker ${index} never got the lock`);
    break;
  }
  held += 1;
  try {
    closeSync(openSync(marker, "wx"));
  } catch (error) {
    violations.push(`worker ${index} round ${round}: lock held twice (${error.code})`);
    release();
    continue;
  }
  pause(Math.random() * 2);
  unlinkSync(marker);
  if (Math.random() < 0.3) {
    // "Die" holding the lock: a dead run's lock now stands in its place.
    const temporary = `${lock}.${randomUUID()}.dying`;
    writeFileSync(temporary, `999999999@${hostname()} ${randomUUID()}\n`, { mode: 0o600 });
    renameSync(temporary, lock);
  } else {
    release();
  }
}

process.stdout.write(JSON.stringify({ held, violations }));
