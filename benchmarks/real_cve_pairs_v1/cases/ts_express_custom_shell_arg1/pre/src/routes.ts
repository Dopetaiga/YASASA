import express from "express";
import { runToolTask } from "./service";

const app = express();
app.post("/api/task", (req, res) => {
  const ctx = { workspace: "main" };
  const cmd = req.body.command;
  res.json({ out: runToolTask(ctx, cmd) });
});
