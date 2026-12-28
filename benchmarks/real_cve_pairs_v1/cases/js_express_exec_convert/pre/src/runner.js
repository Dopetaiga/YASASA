const child_process = require("child_process");

function runConvert(format) {
  const cmd = "ffmpeg -i input.bin -f " + format + " out.bin";
  return child_process.exec(cmd);
}

module.exports = { runConvert };
