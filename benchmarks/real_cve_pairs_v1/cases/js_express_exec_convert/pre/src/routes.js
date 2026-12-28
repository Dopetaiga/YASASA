const express = require("express");
const { convertMedia } = require("./service");

const app = express();
app.get("/api/convert", (req, res) => {
  const fmt = req.query.format;
  convertMedia(fmt);
  res.json({ ok: true });
});
