const { evalFormula } = require("./evaluator");

function computeFormula(expr) {
  return evalFormula(expr);
}

module.exports = { computeFormula };
