const express = require("express");
const { fetchPreview } = require("./service");

const app = express();
app.get("/api/preview", async (req, res) => {
  const key = req.query.key;
  await fetchPreview(key);
  res.json({ ok: true });
});
