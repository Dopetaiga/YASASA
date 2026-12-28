const { resolveUpstream } = require("./validators");

async function requestPreview(key) {
  const targetUrl = resolveUpstream(key);
  return fetch(targetUrl);
}

module.exports = { requestPreview };
