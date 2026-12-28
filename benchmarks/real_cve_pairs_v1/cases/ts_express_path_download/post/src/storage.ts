import fs from "fs";
import path from "path";
import { DOWNLOAD_DIR } from "./config";
import { assertWithinRoot } from "./validators";

export function readArtifact(fileName: string): string {
  const baseName = path.basename(fileName);
  const fullPath = assertWithinRoot(DOWNLOAD_DIR, baseName);
  return fs.readFileSync(fullPath, "utf8");
}
