const fs = require("fs");
const path = require("path");
const { PUBLIC_DIR } = require("./config");

function readAssetFile(assetName) {
  const fullPath = path.join(PUBLIC_DIR, assetName);
  return fs.readFileSync(fullPath, "utf8");
}

module.exports = { readAssetFile };
