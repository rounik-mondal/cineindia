require('dotenv').config();
const express = require('express');
// const { Pool } = require('pg');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const pool = require("./db")

const { fileURLToPath } = require("url");
const path = require('path')

const app = express();
app.use(cors());
app.use(express.json());

// const pool = new Pool({ connectionString: process.env.DATABASE_URL });

// --- AUTHENTICATION ---

// 1. Register
app.post('/auth/register', async (req, res) => {
  const { name, email, password } = req.body;
  const hashed = await bcrypt.hash(password, 10);
  
  try {
    const result = await pool.query(
      'INSERT INTO users (name, email, password, my_list) VALUES ($1, $2, $3, $4) RETURNING id, name, email',
      [name, email, hashed, '[]']
    );
    const user = result.rows[0];
    const token = jwt.sign({ id: user.id }, process.env.JWT_SECRET, { expiresIn: '7d' });
    res.json({ token, user: { name: user.name, email: user.email, list: [] } });
  } catch (err) {
    if (err.code === '23505') return res.status(400).json({ error: 'Email already exists' });
    res.status(500).json({ error: 'Server error' });
  }
});

// 2. Login
app.post('/auth/login', async (req, res) => {
  const { email, password } = req.body;
  
  try {
    const result = await pool.query('SELECT * FROM users WHERE email = $1', [email]);
    if (result.rows.length === 0) return res.status(401).json({ error: 'User not found' });

    const user = result.rows[0];
    const validPass = await bcrypt.compare(password, user.password);
    if (!validPass) return res.status(401).json({ error: 'Invalid password' });

    const token = jwt.sign({ id: user.id }, process.env.JWT_SECRET, { expiresIn: '7d' });
    
    // Send back the user info AND their list
    res.json({ 
      token, 
      user: { 
        name: user.name, 
        email: user.email, 
        list: user.my_list || [] 
      } 
    });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// --- MY LIST FEATURES ---

// Middleware to verify Token
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  if (!token) return res.sendStatus(401);

  jwt.verify(token, process.env.JWT_SECRET, (err, user) => {
    if (err) return res.sendStatus(403);
    req.user = user;
    next();
  });
};

// 3. Add to List
app.post('/user/list/add', authenticateToken, async (req, res) => {
  const { movie } = req.body; // Expects full movie object
  const userId = req.user.id;

  try {
    // 1. Get current list
    const { rows } = await pool.query('SELECT my_list FROM users WHERE id = $1', [userId]);
    let currentList = rows[0].my_list || [];

    // 2. Check duplicate
    const exists = currentList.find(m => m.id === movie.id);
    if (exists) return res.json({ list: currentList }); // Return existing if duplicate

    // 3. Add & Update
    currentList.push(movie);
    await pool.query('UPDATE users SET my_list = $1 WHERE id = $2', [JSON.stringify(currentList), userId]);
    
    res.json({ list: currentList });
  } catch (err) {
    res.status(500).json({ error: 'Failed to update list' });
  }
});

// 4. Remove from List
app.post('/user/list/remove', authenticateToken, async (req, res) => {
  const { movieId } = req.body;
  const userId = req.user.id;

  try {
    const { rows } = await pool.query('SELECT my_list FROM users WHERE id = $1', [userId]);
    let currentList = rows[0].my_list || [];

    // Filter out the movie
    const newList = currentList.filter(m => m.id !== movieId);

    await pool.query('UPDATE users SET my_list = $1 WHERE id = $2', [JSON.stringify(newList), userId]);
    res.json({ list: newList });
  } catch (err) {
    res.status(500).json({ error: 'Failed to remove' });
  }
});


app.use(express.static(path.join(__dirname, "frontend/dist")));

app.use((req, res) => {
  res.sendFile(path.join(__dirname, "frontend/dist", "index.html"));
});


const PORT = process.env.PORT || 3001;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));