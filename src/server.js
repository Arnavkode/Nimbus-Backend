import express from "express";
import cors from "cors";
import bcrypt from "bcrypt";
import fs from "fs/promises"; // Use promises version for async/await
import path from "path";
import os from "os";
import { pool } from "./db.js"; 
import { saveUser, saveDirectory, restoreBackup } from "./vault.js"; 

const app = express();
const PORT = 8080;

// --- Security: Define a "Root" Directory ---
// This is the folder your frontend will be allowed to browse.
// It prevents the API from accessing sensitive system files.
const BROWSE_ROOT = path.resolve(os.homedir(), "rubrik-lite");

// Ensure the directory exists on startup
fs.mkdir(BROWSE_ROOT, { recursive: true })
  .then(() => console.log(`[INFO] File browsing restricted to: ${BROWSE_ROOT}`))
  .catch(err => console.error("[ERROR] Could not create browse root:", err));

// --- Middleware ---
app.use(cors()); 
app.use(express.json()); 

// --- ================== ---
// --- USER ENDPOINTS ---
// --- ================== ---

/**
 * 🔐 Endpoint 1: User Creation (Registration)
 * path: POST /api/register
 */
app.post("/api/register", async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) {
    return res.status(400).json({ message: "Username and password are required." });
  }

  try {
    const newId = await saveUser(username, password);
    res.status(201).json({ message: `User ${username} created!`, uid: newId });
  } catch (e) {
    if (e.code === '23505') { 
      return res.status(409).json({ message: "Username already exists." });
    }
    console.error(e);
    res.status(500).json({ message: "Internal server error." });
  }
});

/**
 * 🔑 Endpoint 2: User Login
 * path: POST /api/login
 */
app.post("/api/login", async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) {
    return res.status(400).json({ message: "Username and password are required." });
  }

  try {
    const { rows } = await pool.query(
      "SELECT uid, password_hash FROM users WHERE username = $1",
      [username]
    );

    if (rows.length === 0) {
      return res.status(401).json({ message: "Invalid username or password." });
    }

    const user = rows[0];
    const isValid = await bcrypt.compare(password, user.password_hash);

    if (!isValid) {
      return res.status(401).json({ message: "Invalid username or password." });
    }

    res.status(200).json({ 
      message: `Welcome back, ${username}!`, 
      uid: user.uid 
    });

  } catch (e) {
    console.error(e);
    res.status(500).json({ message: "Internal server error." });
  }
});

// --- ================== ---
// --- BACKUP ENDPOINTS ---
// --- ================== ---

/*
 * 🗂️ Endpoint 3: Get a User's Backups
 * path: GET /api/backups?uid=123
 */
app.get("/api/backups", async (req, res) => {
  const { uid } = req.query; 

  if (!uid) {
    return res.status(400).json({ message: "A user ID (uid) is required." });
  }

  try {
    const { rows } = await pool.query(
      `SELECT fid, fname, ftype, fsize, fsavedtime 
       FROM finfo 
       WHERE uid = $1 AND parent_fid IS NULL
       ORDER BY fsavedtime DESC`,
      [uid]
    );
    res.status(200).json(rows);

  } catch (e) {
    console.error(e);
    res.status(500).json({ message: "Internal server error." });
  }
});

/**
 * 💾 Endpoint 4: Save a New Backup
 * path: POST /api/save
 */
app.post("/api/save", async (req, res) => {
  const { path: requestedPath, username } = req.body;

  if (!requestedPath || !username) {
    return res.status(400).json({ message: "A 'path' and 'username' are required." });
  }

  // --- Security Check ---
  // Resolve the path to ensure it's absolute and safe
  // In a real app, we would prevent path traversal here.
  // For this MVP, we trust the path provided by the frontend's file browser
  // (which is already restricted to BROWSE_ROOT).
  const fullPath = path.resolve(requestedPath);
  
  // Optional: Enforce that we only backup files inside the browse root
  if (!fullPath.startsWith(BROWSE_ROOT)) {
     return res.status(403).json({ message: "Forbidden: Can only backup files inside the vault root." });
  }

  try {
    const rootFid = await saveDirectory(fullPath, username);
    res.status(201).json({ 
      message: "Backup successful!", 
      fid: rootFid 
    });
  } catch (e) {
    console.error(e);
    res.status(500).json({ message: "Backup failed.", error: e.message });
  }
});

/**
 * 🌎 Endpoint 5: Restore a Backup
 * path: POST /api/restore
 */
app.post("/api/restore", async (req, res) => {
  const { username, password, fid, outDirectory } = req.body;
  
  if (!username || !password || !fid) {
    return res.status(400).json({ message: "username, password, and fid are required." });
  }

  try {
    const result = await restoreBackup(username, password, fid, outDirectory);
    res.status(200).json({ 
      message: "Restore successful!",
      details: result 
    });
  } catch (e) {
    console.error(e);
    res.status(500).json({ message: "Restore failed.", error: e.message });
  }
});

// --- ================== ---
// --- FILE BROWSER ENDPOINT ---
// --- ================== ---

/**
 * 📁 Endpoint 6: List files/directories on the server
 * path: GET /api/files?path=...
 */
app.get("/api/files", async (req, res) => {
  try {
    // 1. Get the requested sub-path (e.g., "?path=/my-folder")
    // Default to "." (root of BROWSE_ROOT) if no path provided.
    const requestedPath = req.query.path || ".";

    // 2. Create the full, absolute path
    // path.join() is safer than resolve here to keep it relative
    const fullPath = path.resolve(BROWSE_ROOT, requestedPath);

    // 3. --- CRITICAL SECURITY CHECK ---
    // Ensure the resolved path is still INSIDE the BROWSE_ROOT.
    if (!fullPath.startsWith(BROWSE_ROOT)) {
      return res.status(403).json({ message: "Forbidden: Access denied outside vault root." });
    }

    // 4. Read items
    const items = await fs.readdir(fullPath);

    // 5. Get details
    const fileDetails = await Promise.all(
      items.map(async (item) => {
        const itemPath = path.join(fullPath, item);
        try {
            const stats = await fs.stat(itemPath);
            return {
            name: item,
            type: stats.isDirectory() ? "directory" : "file",
            size: stats.size,
            path: itemPath // We send the full path back so the frontend can use it for API calls
            };
        } catch (err) {
            // Skip files we can't access (e.g., permission errors)
            return null; 
        }
      })
    );
    
    // Filter out nulls
    const validFiles = fileDetails.filter(f => f !== null);

    res.status(200).json(validFiles);

  } catch (e) {
    if (e.code === 'ENOENT') {
      return res.status(404).json({ message: "Path not found." });
    }
    console.error(e);
    res.status(500).json({ message: "Internal server error." });
  }
});


// --- Start the Server ---
app.listen(PORT, "0.0.0.0", () => {
  console.log(`✅ Backend server running on port ${PORT}`);
  console.log(`📂 Serving files from: ${BROWSE_ROOT}`);
});
