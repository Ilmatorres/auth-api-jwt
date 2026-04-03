const express = require("express");
const sqlite3 = require("sqlite3").verbose();
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const path = require("path");

const app = express();
app.use(express.json());
app.use(cors());
app.use(express.static(path.join(__dirname, "public")));

const SECRET = "segredo_super_forte_jwt_2026";

// Banco
const db = new sqlite3.Database("./database.db");

// Criar tabela
db.run(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    email TEXT,
    password TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )
`);

// ========== CADASTRO ==========
app.post("/register", async (req, res) => {
  const { username, email, password } = req.body;

  if (!username || !password) {
    return res.status(400).json({ error: "Username e password sao obrigatorios" });
  }
  if (password.length < 4) {
    return res.status(400).json({ error: "Password deve ter pelo menos 4 caracteres" });
  }

  const hash = await bcrypt.hash(password, 10);

  db.run(
    "INSERT INTO users (username, email, password) VALUES (?, ?, ?)",
    [username, email || null, hash],
    function (err) {
      if (err) return res.status(400).json({ error: "Username ja existe" });
      res.json({ message: "Usuario criado com sucesso!", id: this.lastID });
    }
  );
});

// ========== LOGIN ==========
app.post("/login", (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.status(400).json({ error: "Username e password sao obrigatorios" });
  }

  db.get("SELECT * FROM users WHERE username = ?", [username], async (err, user) => {
    if (!user) return res.status(400).json({ error: "Usuario nao encontrado" });

    const valid = await bcrypt.compare(password, user.password);
    if (!valid) return res.status(401).json({ error: "Password invalida" });

    const token = jwt.sign({ id: user.id, username: user.username }, SECRET, { expiresIn: "1h" });

    res.json({ message: "Login com sucesso!", token, username: user.username });
  });
});

// ========== MIDDLEWARE DE PROTECAO ==========
function authMiddleware(req, res, next) {
  const authHeader = req.headers["authorization"];
  if (!authHeader) return res.status(401).json({ error: "Token necessario" });

  const token = authHeader.split(" ")[1];
  try {
    const decoded = jwt.verify(token, SECRET);
    req.userId = decoded.id;
    next();
  } catch {
    res.status(401).json({ error: "Token invalido ou expirado" });
  }
}

// ========== ROTAS PROTEGIDAS ==========
app.get("/profile", authMiddleware, (req, res) => {
  db.get("SELECT id, username, email, created_at FROM users WHERE id = ?", [req.userId], (err, user) => {
    if (!user) return res.status(404).json({ error: "Usuario nao encontrado" });
    res.json(user);
  });
});

app.get("/users", authMiddleware, (req, res) => {
  db.all("SELECT id, username, email, created_at FROM users ORDER BY created_at DESC", [], (err, rows) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json(rows);
  });
});

app.put("/profile", authMiddleware, async (req, res) => {
  const { email, password } = req.body;
  if (password) {
    const hash = await bcrypt.hash(password, 10);
    db.run("UPDATE users SET email = ?, password = ? WHERE id = ?", [email, hash, req.userId], (err) => {
      if (err) return res.status(500).json({ error: err.message });
      res.json({ message: "Perfil atualizado!" });
    });
  } else {
    db.run("UPDATE users SET email = ? WHERE id = ?", [email, req.userId], (err) => {
      if (err) return res.status(500).json({ error: err.message });
      res.json({ message: "Perfil atualizado!" });
    });
  }
});

app.delete("/profile", authMiddleware, (req, res) => {
  db.run("DELETE FROM users WHERE id = ?", [req.userId], (err) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ message: "Conta eliminada!" });
  });
});

// Servidor
app.listen(3002, () => {
  console.log("API Auth rodando em http://localhost:3002");
});
