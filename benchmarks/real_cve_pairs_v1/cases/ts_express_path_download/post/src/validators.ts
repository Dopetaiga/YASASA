import path from "path";

export function assertWithinRoot(root: string, relFile: string): string {
  const base = path.resolve(root);
  const resolved = path.resolve(base, relFile);
  if (!resolved.startsWith(base + path.sep)) {
    throw new Error("Path escapes download root");
  }
  return resolved;
}
