const child_process = require("child_process");
const { ensureFormat } = require("./validators");

function runConvert(format) {
  const safeFormat = ensureFormat(format);
  return child_process.execFile("ffmpeg", ["-i", "input.bin", "-f", safeFormat, "out.bin"]);
}

module.exports = { runConvert };
