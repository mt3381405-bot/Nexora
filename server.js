const express = require("express");
const session = require("express-session");
const crypto = require("crypto");
const fs = require("fs");

const app = express();
const FILE = "keys.json";

if (!process.env.ADMIN_PASSWORD || !process.env.SESSION_SECRET) {
  console.error("Set ADMIN_PASSWORD and SESSION_SECRET first");
  process.exit(1);
}

app.use(express.json());
app.use(express.urlencoded({extended:true}));

app.use(session({
  secret:process.env.SESSION_SECRET,
  resave:false,
  saveUninitialized:false,
  cookie:{
    httpOnly:true,
    sameSite:"strict",
    secure:false,
    maxAge:86400000
  }
}));

let keys = fs.existsSync(FILE)
 ? JSON.parse(fs.readFileSync(FILE,"utf8"))
 : [];

function saveKeys(){
 fs.writeFileSync(FILE,JSON.stringify(keys,null,2));
}

function adminOnly(req,res,next){

const express = require("express");
const session = require("express-session");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const app = express();
const FILE = path.join(__dirname, "keys.json");

const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
const SESSION_SECRET = process.env.SESSION_SECRET;

if (!ADMIN_PASSWORD || !SESSION_SECRET) {
  console.error("ADMIN_PASSWORD and SESSION_SECRET are required");
  process.exit(1);
}

app.set("trust proxy", 1);
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

app.use(session({
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "strict",
    secure: process.env.NODE_ENV === "production",
    maxAge: 24 * 60 * 60 * 1000
  }
}));

let keys = [];

try {
  if (fs.existsSync(FILE)) {
    keys = JSON.parse(fs.readFileSync(FILE, "utf8"));
  }
} catch (error) {
  console.error("Could not read keys.json:", error);
  process.exit(1);
}

function saveKeys() {
  fs.writeFileSync(FILE, JSON.stringify(keys, null, 2));
}

function adminOnly(req, res, next) {
  if (!req.session.admin) {
    return res.status(401).json({ error: "Admin login required" });
  }
  next();
}

function userOnly(req, res, next) {
  const item = keys.find(k => k.key === req.session.userKey);

  if (!item || item.expires <= Date.now()) {
    req.session.userKey = null;
    return res.status(401).json({ error: "Key expired or revoked" });
  }

  next();
}

// Website pages
app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "index.html"));
});

app.get("/admin.html", (req, res) => {
  res.sendFile(path.join(__dirname, "admin.html"));
});

app.get("/dashboard.html", userOnly, (req, res) => {
  res.sendFile(path.join(__dirname, "dashboard.html"));
});

// Admin login
app.post("/admin/login", (req, res) => {
  if (req.body.password !== ADMIN_PASSWORD) {
    return res.status(401).json({ error: "Wrong password" });
  }

  req.session.admin = true;
  res.json({ message: "Login successful" });
});

// Generate access key
app.post("/admin/generate", adminOnly, (req, res) => {
  const days = Number(req.body.days);

  if (![1, 7, 30].includes(days)) {
    return res.status(400).json({ error: "Invalid duration" });
  }

  const item = {
    key: "NEX-" + crypto.randomBytes(8).toString("hex").toUpperCase(),
    days,
    created: Date.now(),
    expires: Date.now() + days * 86400000
  };

  keys.push(item);
  saveKeys();

  res.json(item);
});

// Get all keys
app.get("/admin/keys", adminOnly, (req, res) => {
  res.json(keys.map(k => ({
    key: k.key,
    days: k.days,
    expires: k.expires,
    status: k.expires > Date.now() ? "Active" : "Expired"
  })));
});

// Delete / revoke key
app.delete("/admin/keys/:key", adminOnly, (req, res) => {
  const before = keys.length;

  keys = keys.filter(k => k.key !== req.params.key);

  if (keys.length === before) {
    return res.status(404).json({ error: "Key not found" });
  }

  saveKeys();
  res.json({ message: "Key revoked successfully" });
});

// User key login
app.post("/key/login", (req, res) => {
  const key = String(req.body.key || "").trim();

  const item = keys.find(k =>
    k.key === key && k.expires > Date.now()
  );

  if (!item) {
    return res.status(401).json({
      error: "Invalid or expired key"
    });
  }

  req.session.userKey = item.key;
  res.json({ message: "Access granted" });
});

// Current user information
app.get("/key/me", userOnly, (req, res) => {
  const item = keys.find(k => k.key === req.session.userKey);

  res.json({
    key: item.key,
    expires: item.expires,
    remaining: Math.max(0, item.expires - Date.now()),
    status: "Active"
  });
});

// User logout
app.post("/key/logout", (req, res) => {
  req.session.userKey = null;
  res.json({ message: "Logged out" });
});

// Start server
const PORT = process.env.PORT || 3000;

app.listen(PORT, "0.0.0.0", () => {
  console.log("NEXORA running on port " + PORT);
});
