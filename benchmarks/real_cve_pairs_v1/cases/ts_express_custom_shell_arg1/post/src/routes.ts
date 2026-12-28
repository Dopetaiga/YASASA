import express from "express";
import { runToolTask } from "./service";

const app = express();
app.post("/api/task", (req, res) => {
  const ctx = { workspace: "main" };
  const taskName = req.body.taskName;
  res.json({ out: runToolTask(ctx, taskName) });
});
