const express = require("express");
const crypto = require("crypto");
const { Pool, types } = require("pg");

const app = express();
const PORT = process.env.PORT || 3000;
const COUNTRIES_KEY = process.env.RESTCOUNTRIES_KEY;

// Postgres sends exact money (NUMERIC) as text. Turn it into a number for the page.
types.setTypeParser(1700, value => parseFloat(value));

// A "pool" = a few ready-to-use connections to the database
const pool = new Pool({ connectionString: process.env.DATABASE_URL });

app.use(express.static("public"));
app.use(express.json());

// ---------- DATABASE SETUP ----------
async function setupDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id            SERIAL PRIMARY KEY,
      username      TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
    );

    CREATE TABLE IF NOT EXISTS sessions (
      token      TEXT PRIMARY KEY,
      user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );

    CREATE TABLE IF NOT EXISTS products (
      id         SERIAL PRIMARY KEY,
      name       TEXT NOT NULL,
      price      NUMERIC(12,2) NOT NULL CHECK (price > 0),
      seller     TEXT NOT NULL,
      user_id    INTEGER NOT NULL REFERENCES users(id),
      created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      updated_at TIMESTAMPTZ
    );
  `);
  console.log("🐘 Database tables ready");
}

// ---------- HELPERS ----------

async function getCountry(code) {
  try {
    const response = await fetch(
      `https://api.restcountries.com/countries/v5/codes.alpha_2/${code}`,
      { headers: { Authorization: `Bearer ${COUNTRIES_KEY}` } }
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

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(password, salt, 64).toString("hex");
  return `${salt}:${hash}`;
}

function checkPassword(password, stored) {
  const [salt, hash] = stored.split(":");
  const attempt = crypto.scryptSync(password, salt, 64);
  return crypto.timingSafeEqual(attempt, Buffer.from(hash, "hex"));
}

// The security guard
async function requireLogin(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : null;
  if (!token) {
    return res.status(401).json({ error: "Please log in first 🔐" });
  }

  const result = await pool.query(`
    SELECT users.id, users.username
    FROM sessions
    JOIN users ON users.id = sessions.user_id
    WHERE sessions.token = $1
  `, [token]);

  const user = result.rows[0];
  if (!user) {
    return res.status(401).json({ error: "Your login has expired. Please log in again." });
  }
  req.user = user;
  next();
}

// ---------- CITY EXPLORER ----------

app.get("/api/hello", (req, res) => {
  res.json({ message: "Hello from MY OWN API! 🎉" });
});

app.get("/api/explore", async (req, res) => {
  const city = (req.query.city || "").trim();
  if (city === "") {
    return res.status(400).json({ error: "Please type a city name first. ✏️" });
  }

  const geoResponse = await fetch(
    `https://geocoding-api.open-meteo.com/v1/search?name=${encodeURIComponent(city)}&count=1`
  );
  const geoData = await geoResponse.json();
  if (!geoData.results) {
    return res.status(404).json({ error: `I couldn't find a city called "${city}". 🤷` });
  }
  const place = geoData.results[0];

  const [weatherResponse, country] = await Promise.all([
    fetch(`https://api.open-meteo.com/v1/forecast?latitude=${place.latitude}&longitude=${place.longitude}&current=temperature_2m,relative_humidity_2m,wind_speed_10m`),
    getCountry(place.country_code)
  ]);
  if (!weatherResponse.ok) {
    return res.status(502).json({ error: "The weather service had a problem. Try again later." });
  }
  const now = (await weatherResponse.json()).current;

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
});

// ---------- AUTH ----------

app.post("/api/register", async (req, res) => {
  const username = (req.body.username || "").trim().toLowerCase();
  const password = req.body.password || "";
  if (username.length < 3 || password.length < 6) {
    return res.status(400).json({ error: "Username needs 3+ characters and password 6+ characters" });
  }

  const existing = await pool.query("SELECT id FROM users WHERE username = $1", [username]);
  if (existing.rows.length > 0) {
    return res.status(409).json({ error: "That username is already taken" });
  }

  const result = await pool.query(
    "INSERT INTO users (username, password_hash) VALUES ($1, $2) RETURNING id, username",
    [username, hashPassword(password)]
  );
  res.status(201).json(result.rows[0]);
});

app.post("/api/login", async (req, res) => {
  const username = (req.body.username || "").trim().toLowerCase();
  const password = req.body.password || "";

  const result = await pool.query("SELECT * FROM users WHERE username = $1", [username]);
  const user = result.rows[0];
  if (!user || !checkPassword(password, user.password_hash)) {
    return res.status(401).json({ error: "Wrong username or password" });
  }

  const token = crypto.randomBytes(32).toString("hex");
  await pool.query("INSERT INTO sessions (token, user_id) VALUES ($1, $2)", [token, user.id]);
  res.json({ token, user: { id: user.id, username: user.username } });
});

app.get("/api/me", requireLogin, (req, res) => {
  res.json(req.user);
});

app.post("/api/logout", requireLogin, async (req, res) => {
  await pool.query("DELETE FROM sessions WHERE token = $1", [req.headers.authorization.slice(7)]);
  res.json({ message: "Logged out 👋" });
});

// ---------- PRODUCTS ----------

function validateProduct(body) {
  const { name, price } = body;
  if (!name || typeof price !== "number" || price <= 0) {
    return "Please send a name and a price above 0";
  }
  return null;
}

async function findProduct(idText) {
  const id = Number(idText);
  if (!Number.isInteger(id)) return undefined;   // "abc" is not a valid id
  const result = await pool.query("SELECT * FROM products WHERE id = $1", [id]);
  return result.rows[0];
}

app.get("/api/products", async (req, res) => {
  const result = await pool.query("SELECT * FROM products ORDER BY id");
  res.json(result.rows);
});

app.get("/api/products/:id", async (req, res) => {
  const product = await findProduct(req.params.id);
  if (!product) {
    return res.status(404).json({ error: "Product not found" });
  }
  res.json(product);
});

app.post("/api/products", requireLogin, async (req, res) => {
  const error = validateProduct(req.body);
  if (error) {
    return res.status(400).json({ error });
  }

  const { name, price } = req.body;
  const result = await pool.query(
    "INSERT INTO products (name, price, seller, user_id) VALUES ($1, $2, $3, $4) RETURNING *",
    [name, price, req.user.username, req.user.id]
  );
  res.status(201).json(result.rows[0]);
});

app.put("/api/products/:id", requireLogin, async (req, res) => {
  const existing = await findProduct(req.params.id);
  if (!existing) {
    return res.status(404).json({ error: "Product not found" });
  }
  if (existing.user_id !== req.user.id) {
    return res.status(403).json({ error: "You can only edit your own products 🚫" });
  }

  const error = validateProduct(req.body);
  if (error) {
    return res.status(400).json({ error });
  }

  const { name, price } = req.body;
  const result = await pool.query(
    "UPDATE products SET name = $1, price = $2, updated_at = now() WHERE id = $3 RETURNING *",
    [name, price, existing.id]
  );
  res.json(result.rows[0]);
});

app.delete("/api/products/:id", requireLogin, async (req, res) => {
  const product = await findProduct(req.params.id);
  if (!product) {
    return res.status(404).json({ error: "Product not found" });
  }
  if (product.user_id !== req.user.id) {
    return res.status(403).json({ error: "You can only delete your own products 🚫" });
  }

  await pool.query("DELETE FROM products WHERE id = $1", [product.id]);
  res.json({ message: "Product deleted", product });
});

// ---------- SAFETY NET: catches ANY unexpected error ----------
app.use((err, req, res, next) => {
  console.log("❌ Server error:", err.message);
  res.status(500).json({ error: "Something went wrong on our server." });
});

// ---------- START: set up the database FIRST, then open the doors ----------
setupDatabase()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`✅ My API is running at http://localhost:${PORT}`);
      console.log(COUNTRIES_KEY ? "🔑 Country key loaded" : "⚠️ No country key found");
    });
  })
  .catch(error => {
    console.log("❌ Could not connect to the database:", error.message);
    process.exit(1);
  });