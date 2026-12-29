import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { IoError } from "./io.js";

export function findProjectRoot(startUrl: string = import.meta.url): string {
  let dir = dirname(fileURLToPath(startUrl));
  for (let i = 0; i < 12; i++) {
    if (existsSync(join(dir, "policies", "release-16kb.json")) && existsSync(join(dir, "schemas"))) {
      return dir;
    }
    const parent = dirname(dir);
    if (parent === dir) {
      break;
    }
    dir = parent;
  }
  throw new IoError("unable to locate reapk project root with policies/ and schemas/");
}
