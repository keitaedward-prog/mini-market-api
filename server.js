const express = require("express");
const app = express();
const fs = require("fs");          // lets Node read and write files
const crypto = require("crypto");   // built-in tools for hashing and random codes
const PORT = process.env.PORT || 3000;   // Render gives us a port; on our laptop we use 3000

// Read the secret key from the .env safe
const COUNTRIES_KEY = process.env.RESTCOUNTRIES_KEY;

// Serve our web page from the "public" folder
app.use(express.static("public"));
app.use(express.json());   // lets our API read JSON bodies from POST requests

// ---------- HELPERS (our backend's own little waiters) ----------

// Country info: a "nice to have", so it returns null instead of crashing
async function getCountry(code) {
  try {
    const response = await fetch(
      `https://api.restcountries.com/countries/v5/codes.alpha_2/${code}`,
      { headers: { Authorization: `Bearer ${COUNTRIES_KEY}` } }   // 🔑 key goes in a HEADER
    );
    if (!response.ok) {
      console.log("⚠️ Country API status:", response.status);
      return null;
    }
    const result = await response.json();
    return result.data.objects[0];
  } catch (error) {
    console.log("⚠️ Country API error:", error.message);
    return null;
  }
}

// ---------- ENDPOINTS ----------

app.get("/api/hello", (req, res) => {
  res.json({ message: "Hello from MY OWN API! 🎉" });
});

// The main endpoint: ONE request from the browser → THREE APIs behind the scenes
app.get("/api/explore", async (req, res) => {
  const city = (req.query.city || "").trim();
  if (city === "") {
    return res.status(400).json({ error: "Please type a city name first. ✏️" });
  }

  try {
    // API #1: find the city
    const geoResponse = await fetch(
      `https://geocoding-api.open-meteo.com/v1/search?name=${encodeURIComponent(city)}&count=1`
    );
    const geoData = await geoResponse.json();
    if (!geoData.results) {
      return res.status(404).json({ error: `I couldn't find a city called "${city}". 🤷` });
    }
    const place = geoData.results[0];

    // API #2 and #3 at the same time
    const [weatherResponse, country] = await Promise.all([
      fetch(`https://api.open-meteo.com/v1/forecast?latitude=${place.latitude}&longitude=${place.longitude}&current=temperature_2m,relative_humidity_2m,wind_speed_10m`),
      getCountry(place.country_code)
    ]);

    if (!weatherResponse.ok) {
      return res.status(502).json({ error: "The weather service had a problem. Try again later." });
    }
    const now = (await weatherResponse.json()).current;

    // ONE clean answer, designed by you
    res.json({
      city: place.name,
      region: place.admin1,
      country: place.country,
      weather: {
        temperature_c: now.temperature_2m,
        humidity_percent: now.relative_humidity_2m,
        wind_kmh: now.wind_speed_10m
      },
      countryInfo: country ? {
        capital: country.capitals?.[0]?.name,
        population: country.population,
        flag: country.flag?.url_png
      } : null
    });

  } catch (error) {
    console.log("❌ Server error:", error.message);
    res.status(500).json({ error: "Something went wrong on our server." });
  }
});

// Debug helper: see ALL the raw country data, e.g. /api/country-raw?code=SL
app.get("/api/country-raw", async (req, res) => {
  const country = await getCountry(req.query.code || "SL");
  res.json(country);
});

// ---------- DATABASE ----------
const { DatabaseSync } = require("node:sqlite");
const db = new DatabaseSync("market.db");

db.exec(`
  CREATE TABLE IF NOT EXISTS products (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    name      TEXT    NOT NULL,
    price     REAL    NOT NULL,
    seller    TEXT    NOT NULL,
    createdAt TEXT    NOT NULL,
    updatedAt TEXT
  );

  CREATE TABLE IF NOT EXISTS users (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    username     TEXT    NOT NULL UNIQUE,
    passwordHash TEXT    NOT NULL,
    createdAt    TEXT    NOT NULL
  );

  CREATE TABLE IF NOT EXISTS sessions (
    token     TEXT    PRIMARY KEY,
    userId    INTEGER NOT NULL,
    createdAt TEXT    NOT NULL
  );
`);

// Add an "owner" column to products (only once)
const columns = db.prepare("PRAGMA table_info(products)").all().map(c => c.name);
if (!columns.includes("userId")) {
  db.exec("ALTER TABLE products ADD COLUMN userId INTEGER");
  console.log("🧱 Added userId column to products");
}

// ---------- PASSWORD HELPERS ----------

// Turn a password into "salt:fingerprint"
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(password, salt, 64).toString("hex");
  return `${salt}:${hash}`;
}

// Check a typed password against the saved fingerprint
function checkPassword(password, stored) {
  const [salt, hash] = stored.split(":");
  const attempt = crypto.scryptSync(password, salt, 64);
  return crypto.timingSafeEqual(attempt, Buffer.from(hash, "hex"));
}

// ---------- THE SECURITY GUARD (middleware) ----------
// Runs BEFORE protected endpoints. No valid token = no entry.
function requireLogin(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : null;

  if (!token) {
    return res.status(401).json({ error: "Please log in first 🔐" });
  }

  const user = db.prepare(`
    SELECT users.id, users.username
    FROM sessions
    JOIN users ON users.id = sessions.userId
    WHERE sessions.token = ?
  `).get(token);

  if (!user) {
    return res.status(401).json({ error: "Your login has expired. Please log in again." });
  }

  req.user = user;   // pass the user along to the endpoint
  next();            // "you may enter" ✅
}

// ---------- AUTH ENDPOINTS ----------

// REGISTER: create an account
app.post("/api/register", (req, res) => {
  const username = (req.body.username || "").trim().toLowerCase();
  const password = req.body.password || "";

  if (username.length < 3 || password.length < 6) {
    return res.status(400).json({ error: "Username needs 3+ characters and password 6+ characters" });
  }

  const existing = db.prepare("SELECT id FROM users WHERE username = ?").get(username);
  if (existing) {
    return res.status(409).json({ error: "That username is already taken" });
  }

  const result = db.prepare(
    "INSERT INTO users (username, passwordHash, createdAt) VALUES (?, ?, ?)"
  ).run(username, hashPassword(password), new Date().toISOString());

  res.status(201).json({ id: Number(result.lastInsertRowid), username });
});

// LOGIN: check password, hand out a token (wristband)
app.post("/api/login", (req, res) => {
  const username = (req.body.username || "").trim().toLowerCase();
  const password = req.body.password || "";

  const user = db.prepare("SELECT * FROM users WHERE username = ?").get(username);

  // Same message for "no such user" and "wrong password", so hackers can't tell which!
  if (!user || !checkPassword(password, user.passwordHash)) {
    return res.status(401).json({ error: "Wrong username or password" });
  }

  const token = crypto.randomBytes(32).toString("hex");
  db.prepare("INSERT INTO sessions (token, userId, createdAt) VALUES (?, ?, ?)")
    .run(token, user.id, new Date().toISOString());

  res.json({ token, user: { id: user.id, username: user.username } });
});

// WHO AM I? Handy for testing your token
app.get("/api/me", requireLogin, (req, res) => {
  res.json(req.user);
});

// LOGOUT: destroy the token
app.post("/api/logout", requireLogin, (req, res) => {
  const token = req.headers.authorization.slice(7);
  db.prepare("DELETE FROM sessions WHERE token = ?").run(token);
  res.json({ message: "Logged out 👋" });
});

// ---------- PRODUCT ENDPOINTS ----------

function validateProduct(body) {
  const { name, price } = body;
  if (!name || typeof price !== "number" || price <= 0) {
    return "Please send a name and a price above 0";
  }
  return null;
}

function findProduct(id) {
  return db.prepare("SELECT * FROM products WHERE id = ?").get(id);
}

// READ all: PUBLIC
app.get("/api/products", (req, res) => {
  res.json(db.prepare("SELECT * FROM products ORDER BY id").all());
});

// READ one: PUBLIC
app.get("/api/products/:id", (req, res) => {
  const product = findProduct(req.params.id);
  if (!product) {
    return res.status(404).json({ error: "Product not found" });
  }
  res.json(product);
});

// CREATE: logged-in users only
app.post("/api/products", requireLogin, (req, res) => {
  const error = validateProduct(req.body);
  if (error) {
    return res.status(400).json({ error });
  }

  const { name, price } = req.body;
  const result = db.prepare(
    "INSERT INTO products (name, price, seller, userId, createdAt) VALUES (?, ?, ?, ?, ?)"
  ).run(name, price, req.user.username, req.user.id, new Date().toISOString());

  res.status(201).json(findProduct(result.lastInsertRowid));
});

// UPDATE: owner only
app.put("/api/products/:id", requireLogin, (req, res) => {
  const existing = findProduct(req.params.id);
  if (!existing) {
    return res.status(404).json({ error: "Product not found" });
  }
  if (existing.userId !== req.user.id) {
    return res.status(403).json({ error: "You can only edit your own products 🚫" });
  }

  const error = validateProduct(req.body);
  if (error) {
    return res.status(400).json({ error });
  }

  const { name, price } = req.body;
  db.prepare("UPDATE products SET name = ?, price = ?, updatedAt = ? WHERE id = ?")
    .run(name, price, new Date().toISOString(), req.params.id);

  res.json(findProduct(req.params.id));
});

// DELETE: owner only
app.delete("/api/products/:id", requireLogin, (req, res) => {
  const product = findProduct(req.params.id);
  if (!product) {
    return res.status(404).json({ error: "Product not found" });
  }
  if (product.userId !== req.user.id) {
    return res.status(403).json({ error: "You can only delete your own products 🚫" });
  }

  db.prepare("DELETE FROM products WHERE id = ?").run(req.params.id);
  res.json({ message: "Product deleted", product });
});

app.listen(PORT, () => {
  console.log(`✅ My API is running at http://localhost:${PORT}`);
  console.log(COUNTRIES_KEY ? "🔑 Country key loaded" : "⚠️ No country key found in .env");
});