const { ALLOWED_FORMATS } = require("./config");

function ensureFormat(fmt) {
  if (!ALLOWED_FORMATS.has(fmt)) {
    throw new Error("Unsupported media format");
  }
  return fmt;
}

module.exports = { ensureFormat };
