import { readArtifact } from "./storage";

export function getDownload(fileName: string): string {
  return readArtifact(fileName);
}
