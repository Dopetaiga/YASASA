const { requestPreview } = require("./httpClient");

async function fetchPreview(key) {
  return requestPreview(key);
}

module.exports = { fetchPreview };
