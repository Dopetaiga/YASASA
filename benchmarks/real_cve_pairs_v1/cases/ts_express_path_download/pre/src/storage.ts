import fs from "fs";
import path from "path";
import { DOWNLOAD_DIR } from "./config";

export function readArtifact(fileName: string): string {
  const fullPath = path.join(DOWNLOAD_DIR, fileName);
  return fs.readFileSync(fullPath, "utf8");
}
