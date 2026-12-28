const { requestPreview } = require("./httpClient");

async function fetchPreview(targetUrl) {
  return requestPreview(targetUrl);
}

module.exports = { fetchPreview };
