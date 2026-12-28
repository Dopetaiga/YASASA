import express from "express";
import { generateReport } from "./service";

const app = express();
app.post("/api/reports", (req, res) => {
  const ctx = { tenant: "default" };
  const preset = req.body.preset;
  res.json({ out: generateReport(ctx, preset) });
});
