// server.js
// Task Management Platform - backend
// Handles: login/sessions, projects, tasks (kanban), user assignment, admin role

const express = require('express');
const session = require('express-session');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcryptjs');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json());
app.use(session({
  secret: process.env.SESSION_SECRET || 'change-this-secret-in-production',
  resave: false,
  saveUninitialized: false,
  cookie: { maxAge: 24 * 60 * 60 * 1000 } // 24 hours
}));
app.use(express.static(path.join(__dirname, 'public')));

const db = new sqlite3.Database('./tasks.db');

// ---- SCHEMA ----
db.serialize(() => {
  db.run(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'user',
      created_at TEXT DEFAULT CURRENT_TIMESTAMP
    )
  `);

  db.run(`
    CREATE TABLE IF NOT EXISTS projects (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      description TEXT,
      created_by INTEGER,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP
    )
  `);

  db.run(`
    CREATE TABLE IF NOT EXISTS tasks (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      project_id INTEGER NOT NULL,
      title TEXT NOT NULL,
      description TEXT,
      status TEXT NOT NULL DEFAULT 'todo',
      assigned_to INTEGER,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP
    )
  `);

  // Seed a default admin account if no users exist yet
  db.get('SELECT COUNT(*) as count FROM users', [], (err, row) => {
    if (!err && row.count === 0) {
      const hash = bcrypt.hashSync('admin123', 10);
      db.run('INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)',
        ['admin', hash, 'admin']);
      console.log('Seeded default admin user -> username: admin, password: admin123 (please change this)');
    }
  });
});

// ---- AUTH MIDDLEWARE ----
function requireAuth(req, res, next) {
  if (!req.session.userId) return res.status(401).json({ error: 'Not logged in' });
  next();
}

function requireAdmin(req, res, next) {
  if (req.session.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
  next();
}

// ---- AUTH ROUTES ----
app.post('/api/register', (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'Username and password required' });
  const hash = bcrypt.hashSync(password, 10);
  db.run('INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)',
    [username, hash, 'user'], function (err) {
      if (err) return res.status(400).json({ error: 'Username already taken' });
      res.json({ id: this.lastID, username });
    });
});

app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  db.get('SELECT * FROM users WHERE username = ?', [username], (err, user) => {
    if (err || !user || !bcrypt.compareSync(password, user.password_hash)) {
      return res.status(401).json({ error: 'Invalid username or password' });
    }
    req.session.userId = user.id;
    req.session.username = user.username;
    req.session.role = user.role;
    res.json({ id: user.id, username: user.username, role: user.role });
  });
});

app.post('/api/logout', (req, res) => {
  req.session.destroy(() => res.json({ ok: true }));
});

app.get('/api/me', (req, res) => {
  if (!req.session.userId) return res.status(401).json({ error: 'Not logged in' });
  res.json({ id: req.session.userId, username: req.session.username, role: req.session.role });
});

// ---- USERS (for assignment dropdowns / admin panel) ----
app.get('/api/users', requireAuth, (req, res) => {
  db.all('SELECT id, username, role, created_at FROM users', [], (err, rows) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json(rows);
  });
});

app.delete('/api/users/:id', requireAuth, requireAdmin, (req, res) => {
  db.run('DELETE FROM users WHERE id = ?', [req.params.id], function (err) {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ deleted: this.changes });
  });
});

// ---- PROJECTS ----
app.get('/api/projects', requireAuth, (req, res) => {
  db.all(`
    SELECT p.*, u.username as created_by_name,
      (SELECT COUNT(*) FROM tasks WHERE project_id = p.id) as task_count
    FROM projects p LEFT JOIN users u ON p.created_by = u.id
    ORDER BY p.id DESC
  `, [], (err, rows) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json(rows);
  });
});

app.post('/api/projects', requireAuth, (req, res) => {
  const { name, description } = req.body;
  if (!name || !name.trim()) return res.status(400).json({ error: 'Project name required' });
  db.run('INSERT INTO projects (name, description, created_by) VALUES (?, ?, ?)',
    [name, description || '', req.session.userId], function (err) {
      if (err) return res.status(500).json({ error: err.message });
      res.json({ id: this.lastID, name, description });
    });
});

app.delete('/api/projects/:id', requireAuth, requireAdmin, (req, res) => {
  db.run('DELETE FROM tasks WHERE project_id = ?', [req.params.id]);
  db.run('DELETE FROM projects WHERE id = ?', [req.params.id], function (err) {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ deleted: this.changes });
  });
});

// ---- TASKS (Kanban) ----
app.get('/api/projects/:id/tasks', requireAuth, (req, res) => {
  db.all(`
    SELECT t.*, u.username as assigned_to_name
    FROM tasks t LEFT JOIN users u ON t.assigned_to = u.id
    WHERE t.project_id = ?
    ORDER BY t.id DESC
  `, [req.params.id], (err, rows) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json(rows);
  });
});

app.post('/api/projects/:id/tasks', requireAuth, (req, res) => {
  const { title, description, assigned_to } = req.body;
  if (!title || !title.trim()) return res.status(400).json({ error: 'Task title required' });
  db.run('INSERT INTO tasks (project_id, title, description, assigned_to) VALUES (?, ?, ?, ?)',
    [req.params.id, title, description || '', assigned_to || null], function (err) {
      if (err) return res.status(500).json({ error: err.message });
      res.json({ id: this.lastID, title, status: 'todo' });
    });
});

// Move a task between kanban columns (todo / in-progress / done)
app.put('/api/tasks/:id/status', requireAuth, (req, res) => {
  const { status } = req.body;
  const valid = ['todo', 'in-progress', 'done'];
  if (!valid.includes(status)) return res.status(400).json({ error: 'Invalid status' });
  db.run('UPDATE tasks SET status = ? WHERE id = ?', [status, req.params.id], function (err) {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ updated: this.changes });
  });
});

app.put('/api/tasks/:id/assign', requireAuth, (req, res) => {
  const { assigned_to } = req.body;
  db.run('UPDATE tasks SET assigned_to = ? WHERE id = ?', [assigned_to || null, req.params.id], function (err) {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ updated: this.changes });
  });
});

app.delete('/api/tasks/:id', requireAuth, (req, res) => {
  db.run('DELETE FROM tasks WHERE id = ?', [req.params.id], function (err) {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ deleted: this.changes });
  });
});

// ---- DASHBOARD STATS ----
app.get('/api/dashboard', requireAuth, (req, res) => {
  db.get('SELECT COUNT(*) as total_projects FROM projects', [], (e1, projects) => {
    db.get(`SELECT
        COUNT(*) as total_tasks,
        SUM(CASE WHEN status = 'todo' THEN 1 ELSE 0 END) as todo,
        SUM(CASE WHEN status = 'in-progress' THEN 1 ELSE 0 END) as in_progress,
        SUM(CASE WHEN status = 'done' THEN 1 ELSE 0 END) as done
      FROM tasks`, [], (e2, tasks) => {
      db.get(`SELECT COUNT(*) as my_tasks FROM tasks WHERE assigned_to = ?`,
        [req.session.userId], (e3, mine) => {
          res.json({
            total_projects: projects.total_projects,
            total_tasks: tasks.total_tasks || 0,
            todo: tasks.todo || 0,
            in_progress: tasks.in_progress || 0,
            done: tasks.done || 0,
            my_tasks: mine.my_tasks || 0
          });
        });
    });
  });
});

app.get('/health', (req, res) => res.json({ status: 'ok' }));

app.listen(PORT, () => {
  console.log(`Task Management Platform running at http://localhost:${PORT}`);
});
