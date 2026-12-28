const express = require("express");
const { readStaticAsset } = require("./service");

const app = express();
app.get("/api/static", (req, res) => {
  const asset = req.query.asset;
  res.send(readStaticAsset(asset));
});
