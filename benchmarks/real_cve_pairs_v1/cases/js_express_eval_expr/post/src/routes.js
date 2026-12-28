const express = require("express");
const { computeFormula } = require("./service");

const app = express();
app.post("/api/calc", (req, res) => {
  const op = req.body.op;
  res.json({ result: computeFormula(op, 1, 2) });
});
