require("dotenv").config();
const express = require("express");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");
const path = require("path");
const pool = require("./db");

const app = express();
app.use(express.json());

/* =========================
   AUTH ROUTES
========================= */

// Register
app.post("/auth/register", async (req, res) => {
  const { name, email, password } = req.body;
  const hashed = await bcrypt.hash(password, 10);

  try {
    const result = await pool.query(
      "INSERT INTO users (name, email, password, my_list) VALUES ($1,$2,$3,$4) RETURNING id,name,email",
      [name, email, hashed, "[]"]
    );

    const user = result.rows[0];
    const token = jwt.sign({ id: user.id }, process.env.JWT_SECRET, {
      expiresIn: "7d",
    });

    res.json({
      token,
      user: { name: user.name, email: user.email, list: [] },
    });
  } catch (err) {
    if (err.code === "23505") {
      return res.status(400).json({ error: "Email already exists" });
    }
    res.status(500).json({ error: "Server error" });
  }
});

// Login
app.post("/auth/login", async (req, res) => {
  const { email, password } = req.body;

  try {
    const result = await pool.query(
      "SELECT * FROM users WHERE email=$1",
      [email]
    );

    if (!result.rows.length)
      return res.status(401).json({ error: "User not found" });

    const user = result.rows[0];
    const valid = await bcrypt.compare(password, user.password);

    if (!valid)
      return res.status(401).json({ error: "Invalid password" });

    const token = jwt.sign({ id: user.id }, process.env.JWT_SECRET, {
      expiresIn: "7d",
    });

    res.json({
      token,
      user: {
        name: user.name,
        email: user.email,
        list: user.my_list || [],
      },
    });
  } catch {
    res.status(500).json({ error: "Server error" });
  }
});

/* =========================
   AUTH MIDDLEWARE
========================= */

const authenticateToken = (req, res, next) => {
  const authHeader = req.headers.authorization;
  const token = authHeader && authHeader.split(" ")[1];
  if (!token) return res.sendStatus(401);

  jwt.verify(token, process.env.JWT_SECRET, (err, user) => {
    if (err) return res.sendStatus(403);
    req.user = user;
    next();
  });
};

/* =========================
   MY LIST ROUTES
========================= */

app.post("/user/list/add", authenticateToken, async (req, res) => {
  const { movie } = req.body;
  const userId = req.user.id;

  try {
    const { rows } = await pool.query(
      "SELECT my_list FROM users WHERE id=$1",
      [userId]
    );

    let list = rows[0].my_list || [];
    if (list.find((m) => m.id === movie.id)) {
      return res.json({ list });
    }

    list.push(movie);
    await pool.query("UPDATE users SET my_list=$1 WHERE id=$2", [
      JSON.stringify(list),
      userId,
    ]);

    res.json({ list });
  } catch {
    res.status(500).json({ error: "Failed to update list" });
  }
});

app.post("/user/list/remove", authenticateToken, async (req, res) => {
  const { movieId } = req.body;
  const userId = req.user.id;

  try {
    const { rows } = await pool.query(
      "SELECT my_list FROM users WHERE id=$1",
      [userId]
    );

    const list = (rows[0].my_list || []).filter(
      (m) => m.id !== movieId
    );

    await pool.query("UPDATE users SET my_list=$1 WHERE id=$2", [
      JSON.stringify(list),
      userId,
    ]);

    res.json({ list });
  } catch {
    res.status(500).json({ error: "Failed to remove" });
  }
});

/* =========================
   SERVE FRONTEND
========================= */

const frontendPath = path.join(__dirname, "frontend/dist");

app.use(express.static(frontendPath));

app.use((req, res) => {
  res.sendFile(path.join(frontendPath, "index.html"));
});

/* =========================
   START SERVER
========================= */

const PORT = process.env.PORT || 3001;
app.listen(PORT, () =>
  console.log(`Server running on port ${PORT}`)
);
