const express = require("express");
const { fetchPreview } = require("./service");

const app = express();
app.get("/api/preview", async (req, res) => {
  const target = req.query.url;
  await fetchPreview(target);
  res.json({ ok: true });
});
