const { runConvert } = require("./runner");

function convertMedia(format) {
  return runConvert(format);
}

module.exports = { convertMedia };
