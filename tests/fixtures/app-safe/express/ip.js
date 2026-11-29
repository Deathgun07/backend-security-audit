const express = require("express");
const app = express();
// One reverse proxy in front: trust exactly one hop, Express then picks the right address
app.set("trust proxy", 1);

function clientIp(req) {
  const hops = (req.headers["x-forwarded-for"] || "").split(",");
  return hops[hops.length - 1].trim();
}
module.exports = { app, clientIp };
