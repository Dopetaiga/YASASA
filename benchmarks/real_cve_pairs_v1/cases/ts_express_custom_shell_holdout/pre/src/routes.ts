import express from "express";
import { generateReport } from "./service";

const app = express();
app.post("/api/reports", (req, res) => {
  const ctx = { tenant: "default" };
  const report = req.body.report;
  res.json({ out: generateReport(ctx, report) });
});
