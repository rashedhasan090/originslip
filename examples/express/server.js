const cors = require("cors");
const express = require("express");
const app = express();

app.use(cors({
  origin: [/^https:\/\/(www\.)?example\.com/, "https://partner.example.net"],
  credentials: true,
}));

app.use((req, res, next) => {
  const origin = req.headers.origin || "";
  if (origin.endsWith("example.com")) {
    res.set("Access-Control-Allow-Origin", origin);
  }
  next();
});
