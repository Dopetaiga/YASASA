const express = require("express");
const { computeFormula } = require("./service");

const app = express();
app.post("/api/calc", (req, res) => {
  const expr = req.body.expr;
  res.json({ result: computeFormula(expr) });
});
