import express from "express";
import { getDownload } from "./service";

const app = express();
app.get("/api/download/:file", (req, res) => {
  const target = req.params.file;
  res.send(getDownload(target));
});
