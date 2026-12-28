const path = require("path");
const { PUBLIC_DIR } = require("../config");

function resolveSafeAsset(assetName) {
  const clean = path.basename(assetName);
  const base = path.resolve(PUBLIC_DIR);
  const resolved = path.resolve(base, clean);
  if (!resolved.startsWith(base + path.sep)) {
    throw new Error("Asset escapes public root");
  }
  return resolved;
}

module.exports = { resolveSafeAsset };
