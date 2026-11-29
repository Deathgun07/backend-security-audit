const express = require("express");
const app = express();
app.set("trust proxy", true);

const attempts = new Map();
function clientIp(req) {
  return req.headers["x-forwarded-for"].split(",")[0].trim();
}
module.exports = { app, attempts, clientIp };
