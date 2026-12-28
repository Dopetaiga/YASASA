async function requestPreview(targetUrl) {
  return fetch(targetUrl);
}

module.exports = { requestPreview };
