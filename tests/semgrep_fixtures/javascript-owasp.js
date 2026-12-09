const express = require("express");
const axios = require("axios");
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const cors = require("cors");
const jwt = require("jsonwebtoken");
const { exec } = require("child_process");
const escapeHtml = require("escape-html");

const app = express();
// ruleid: javascript-cors-any-origin
app.use(cors());
// ok: javascript-cors-any-origin
app.use(cors({ origin: "https://app.example.com" }));

app.get("/fetch", async (req, res) => {
  // ruleid: javascript-ssrf-tainted-url
  const response = await axios.get(req.query.url);
  // ok: javascript-ssrf-tainted-url
  const fixed = await axios.get("https://api.internal/items", { params: { id: req.query.id } });
  res.json([response.data, fixed.data]);
});

app.get("/file", (req, res) => {
  // ruleid: javascript-path-traversal-tainted-file
  res.sendFile(path.join(__dirname, "files", req.params.name));
  // ok: javascript-path-traversal-tainted-file
  fs.readFile(path.join(__dirname, "files", path.basename(req.params.name)), () => {});
});

app.get("/next", (req, res) => {
  // ruleid: javascript-open-redirect-tainted
  res.redirect(req.query.next);
});

app.get("/home", (req, res) => {
  // ok: javascript-open-redirect-tainted
  res.redirect("/home");
});

app.post("/ping", (req, res) => {
  // ruleid: javascript-command-injection-tainted
  exec("ping -c 1 " + req.body.host, () => {});
  res.sendStatus(204);
});

app.post("/calc", (req, res) => {
  // ruleid: javascript-code-injection-tainted
  const value = eval(req.body.expression);
  // ruleid: javascript-code-injection-tainted
  vm.runInNewContext(req.body.script);
  res.json({ value });
});

app.get("/users", async (req, res, db) => {
  // ruleid: javascript-sql-injection-tainted
  await db.query(`SELECT * FROM users WHERE name = '${req.query.name}'`);
  // ok: javascript-sql-injection-tainted
  await db.query("SELECT * FROM users WHERE name = ?", [req.query.name]);
});

app.post("/login", async (req, res, users) => {
  // ruleid: javascript-nosql-injection-tainted
  const user = await users.findOne(req.body);
  // ok: javascript-nosql-injection-tainted
  const byName = await users.findOne({ name: String(req.body.name) === "" ? "x" : "y" });
  res.json([user, byName]);
});

app.get("/echo", (req, res) => {
  // ruleid: javascript-xss-response-tainted
  res.send("<p>" + req.query.text + "</p>");
  // ok: javascript-xss-response-tainted
  res.send("<p>" + escapeHtml(req.query.text) + "</p>");
});

app.get("/session", (req, res) => {
  // ruleid: javascript-cookie-insecure-options
  res.cookie("session", "token", { httpOnly: false, secure: true });
  // ok: javascript-cookie-insecure-options
  res.cookie("session", "token", { httpOnly: true, secure: true });
});

function verifyToken(token, key) {
  // ruleid: javascript-jwt-none-algorithm
  jwt.verify(token, key, { algorithms: ["HS256", "none"] });
  // ok: javascript-jwt-none-algorithm
  return jwt.verify(token, key, { algorithms: ["HS256"] });
}

module.exports = { app, verifyToken };
