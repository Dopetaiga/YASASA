const { readAssetFile } = require("./storage");

function readStaticAsset(assetName) {
  return readAssetFile(assetName);
}

module.exports = { readStaticAsset };
