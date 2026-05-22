import { mkdirSync, appendFileSync } from "node:fs";
import { dirname } from "node:path";

import type { RequestLogEntry } from "./types.js";

function ensureDir(path: string): void {
  try {
    mkdirSync(dirname(path), { recursive: true });
  } catch {
    /** Directory exists */
  }
}

export function appendEventLog(entry: RequestLogEntry, filePath: string): void {
  ensureDir(filePath);
  appendFileSync(filePath, `${JSON.stringify(entry)}\n`, { encoding: "utf8" });
}
