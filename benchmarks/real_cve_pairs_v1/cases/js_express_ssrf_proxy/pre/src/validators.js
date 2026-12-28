const { ALLOWED_UPSTREAMS } = require("./config");

function resolveUpstream(key) {
  if (!Object.prototype.hasOwnProperty.call(ALLOWED_UPSTREAMS, key)) {
    throw new Error("Unknown upstream key");
  }
  return ALLOWED_UPSTREAMS[key];
}

module.exports = { resolveUpstream };
