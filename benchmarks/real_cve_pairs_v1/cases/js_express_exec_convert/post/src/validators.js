const { ALLOWED_FORMATS } = require("./config");

function ensureFormat(fmt) {
  if (!Object.prototype.hasOwnProperty.call(ALLOWED_FORMATS, fmt)) {
    throw new Error("Unsupported media format");
  }
  return ALLOWED_FORMATS[fmt];
}

module.exports = { ensureFormat };
