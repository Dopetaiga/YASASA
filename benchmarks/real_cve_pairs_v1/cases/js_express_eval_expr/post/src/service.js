const { evalFormula } = require("./evaluator");

function computeFormula(op, a, b) {
  return evalFormula(op, a, b);
}

module.exports = { computeFormula };
