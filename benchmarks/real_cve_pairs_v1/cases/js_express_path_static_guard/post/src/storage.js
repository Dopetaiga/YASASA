const fs = require("fs");
const { resolveSafeAsset } = require("./middleware/staticGuard");

function readAssetFile(assetName) {
  const safePath = resolveSafeAsset(assetName);
  return fs.readFileSync(safePath, "utf8");
}

module.exports = { readAssetFile };
