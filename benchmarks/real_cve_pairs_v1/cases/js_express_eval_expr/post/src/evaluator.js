const { SAFE_OPS } = require("./config");

function evalFormula(op, a, b) {
  if (!Object.prototype.hasOwnProperty.call(SAFE_OPS, op)) {
    throw new Error("Unsupported operator");
  }
  return SAFE_OPS[op](Number(a), Number(b));
}

module.exports = { evalFormula };
