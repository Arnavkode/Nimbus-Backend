import fs from "fs";
import path from "path";
import { basename, extname, dirname } from "path";
import { lookup as mimeLookup } from "mime-types";
import { pool } from "./db.js";
import { fileURLToPath } from 'url';
import bcrypt from "bcrypt";
import crypto from "crypto";

// --- CONSTANTS ---
const SALT_ROUNDS = 10;
const BLOCK = 512;
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// !! IN PRODUCTION: This MUST be a 32-byte (256-bit) key
//    and stored securely (e.g., in a .env file), NOT hard-coded.
const MASTER_KEY = crypto.scryptSync("your-secret-password", "salt", 32);
const ALGORITHM = "aes-256-gcm";


// --- HELPER FUNCTIONS ---

/** Read file as 512B padded blocks (returns Buffer[]) */
async function readBlocks(path) {
  const stat = await fs.promises.stat(path);
  if (!stat.isFile()) throw new Error(`Not a regular file: ${path}`);

  const fd = await fs.promises.open(path, "r");
  const blocks = [];
  const hasher = crypto.createHash("sha256");

  try {
    const buf = Buffer.allocUnsafe(BLOCK);
    let pos = 0;
    while (true) {
      const { bytesRead } = await fd.read(buf, 0, BLOCK, pos);
      if (bytesRead === 0) break;

      if (bytesRead < BLOCK) {
        const pad = Buffer.alloc(BLOCK);
        buf.copy(pad, 0, 0, bytesRead);
        blocks.push(pad);
        hasher.update(buf.subarray(0, bytesRead));
        break;
      } else {
        // full block
        blocks.push(Buffer.from(buf)); // copy
        hasher.update(buf);
        pos += BLOCK;
      }
    }

    if (blocks.length === 0 && stat.size === 0) {
      // represent empty file as one zero block (policy)
      blocks.push(Buffer.alloc(BLOCK));
    }

    return { blocks, sha256: hasher.digest("hex"), size: stat.size };
  } finally {
    await fd.close();
  }
}

/**
 * Saves a new user to the database with a hashed password.
 */
export async function saveUser(username, password) {
  // 1. Hash the password
  const passwordHash = await bcrypt.hash(password, SALT_ROUNDS);
  const client = await pool.connect();
  
  try {
    // 2. Store the HASH, not the password
    const { rows: r1 } = await client.query(
      `INSERT INTO users (username, password_hash) 
       VALUES ($1, $2) RETURNING uid`,
      [username, passwordHash] // Pass the hash
    );

    const uid = r1[0].uid;
    console.log("USER SAVED WITH ID: ", uid);
    return uid;

  } catch (e) {
    // No ROLLBACK needed for a single non-transaction query
    throw e;
  } finally {
    client.release();
  }
}


/**
 * The "Manager" function to save a directory or file.
 */
export async function saveDirectory(path, username) {
  // 1. Get the UID
  const { rows: userRows } = await pool.query(`SELECT uid FROM users WHERE username = $1`, [username]);
  if (userRows.length === 0) throw new Error("User not found");
  const uid = userRows[0].uid;

  // 2. Start the recursive save.
  // We pass 'null' as the parent_fid because this is the root.
  const rootFid = await saveNode(path, uid, null);

  console.log(`Successfully saved backup. Root FID is: ${rootFid}`);
  return rootFid; // Return the ID of the root node
}

/**
 * The "Worker" function that recursively saves nodes (files/dirs).
 */
async function saveNode(nodePath, uid, parent_fid) {
  const stat = await fs.promises.stat(nodePath);
  const fname = basename(nodePath);
  let current_fid;
  let client;

  if (stat.isDirectory()) {
    // --- IT'S A DIRECTORY ---
    
    // 1. Save this directory's metadata
    const { rows } = await pool.query(
      `INSERT INTO finfo (parent_fid, fname, ftype, fsize, fdir, fsavedtime, uid)
       VALUES ($1, $2, 'directory', 0, $3, NOW(), $4) RETURNING fid`,
      [parent_fid, fname, nodePath, uid]
    );
    current_fid = rows[0].fid;

    // 2. Walk all its children
    const children = await fs.promises.readdir(nodePath);
    for (const child of children) {
      const childPath = path.join(nodePath, child);
      await saveNode(childPath, uid, current_fid); // Recurse
    }

  } else {
    // --- IT'S A FILE ---
    const ftype = mimeLookup(extname(nodePath)) || "application/octet-stream";
    const { blocks, sha256, size } = await readBlocks(nodePath);

    client = await pool.connect();
    try {
      await client.query("BEGIN");

      // 1. Save finfo, with parent_fid and uid
      const { rows: r1 } = await client.query(
        `INSERT INTO finfo (parent_fid, fname, ftype, fsize, fdir, fsavedtime, uid)
         VALUES ($1, $2, $3, $4, $5, NOW(), $6) RETURNING fid`,
        [parent_fid, fname, ftype, size, dirname(nodePath), uid]
      );
      current_fid = r1[0].fid;
      
      // 2. THIS WAS THE MISSING LINE
      const snapshot_block_list = [];

      // 3. Encrypt and save blocks to vault
      for (const block of blocks) {
        const hash = crypto.createHash('sha256').update(block).digest('hex');
        snapshot_block_list.push(hash);
        
        const iv = crypto.randomBytes(12);
        const cipher = crypto.createCipheriv(ALGORITHM, MASTER_KEY, iv);
        const encryptedContent = Buffer.concat([cipher.update(block), cipher.final()]);
        const authTag = cipher.getAuthTag();

        await client.query(
          `INSERT INTO VAULT_LEDGER (block_hash, iv, auth_tag, encrypted_content)
           VALUES ($1, $2, $3, $4) ON CONFLICT (block_hash) DO NOTHING`,
          [hash, iv, authTag, encryptedContent]
        );
      }
      
      // 4. Save the "recipe" to snapshots
      const { rows: r2 } = await client.query(
        `INSERT INTO snapshots (block_list) VALUES ($1) RETURNING snapshot_id`,
        [snapshot_block_list]
      );
      const vid = r2[0].snapshot_id;

      // 5. Link it in the catalog (without uid)
      await client.query(
        `INSERT INTO catalog (fid, vid) VALUES ($1, $2) RETURNING cid`,
        [current_fid, vid]
      );

      await client.query("COMMIT");
    } catch (e) {
      await client.query("ROLLBACK");
      throw e;
    } finally {
      client.release();
    }
  }
  return current_fid;
}


/**
 * 1. THE "MANAGER" FUNCTION (This is what you call)
 * Authenticates and restores a backup, automatically handling
 * if it's a single file or a full directory.
 */
export async function restoreBackup(username, password, fid, outDirectory = null) {
  try {
    // === 1. USER AUTHENTICATION ===
    const { rows: userRows } = await pool.query(
      `SELECT uid, password_hash from users where username = $1`,
      [username]
    );

    if (userRows.length == 0) {
      console.log("User doesn't exist!");
      return null;
    }
    const passwordHash = userRows[0].password_hash;
    const uid = userRows[0].uid;

    // Securely compare the password
    const isValid = await bcrypt.compare(password, passwordHash);
    
    if (!isValid) {
      console.log("Wrong Password!");
      return;
    }

    // === 2. GET THE NODE'S INFO & CHECK OWNERSHIP ===
    const { rows: nodeRows } = await pool.query(
      `SELECT fname, ftype, fdir 
       FROM finfo
       WHERE fid = $1 AND uid = $2`, 
      [fid, uid]
    );

    if (nodeRows.length === 0) {
      throw new Error(`Backup with fid ${fid} not found or user does not have permission.`);
    }

    const { fname, ftype, fdir } = nodeRows[0];

    // === 3. DETERMINE RESTORE PATH ===
    // If outDirectory is missing, default to one level UP from fdir.
    // This prevents directories from being restored inside themselves.
    const defaultPath = path.dirname(fdir); 
    const baseRestorePath = outDirectory || defaultPath;

    // === 4. RUN THE CORRECT LOGIC ===
    if (ftype === 'directory') {
      const restorePath = path.join(baseRestorePath, `Restored_${fname}`);
      await fs.promises.mkdir(restorePath, { recursive: true });

      console.log(`Restoring directory to ${restorePath}...`);
      await restoreNode(fid, uid, restorePath); 
      console.log("✅ Directory restore complete!");

    } else {
      // --- IT'S A FILE ---
      const restorePath = path.join(baseRestorePath, `Restored_${fname}`);
      console.log(`Restoring file to ${restorePath}...`);
      await restoreFile(fid, uid, restorePath); 
      console.log("✅ File restore complete!");
    }

  } catch (e) {
    console.log("Error during restoration: ", e);
  }
}
/**
 * 2. THE "WORKER" FUNCTION (Recursive)
 * This function restores the children of a given parent folder.
 */
async function restoreNode(parentFid, uid, currentDiskPath) {
  
  // 1. Find all children of the current folder
  const { rows: children } = await pool.query(
    `SELECT fid, fname, ftype FROM finfo WHERE parent_fid = $1 AND uid = $2`,
    [parentFid, uid] // Check ownership for all children
  );

  // 2. Loop through all children
  for (const child of children) {
    const newDiskPath = path.join(currentDiskPath, child.fname);

    if (child.ftype === 'directory') {
      // --- IT'S A DIRECTORY ---
      await fs.promises.mkdir(newDiskPath, { recursive: true });
      await restoreNode(child.fid, uid, newDiskPath);
    } else {
      // --- IT'S A FILE ---
      await restoreFile(child.fid, uid, newDiskPath);
    }
  }
}


/**
 * 3. THE "FILE RESTORER" HELPER
 * This just restores the data for a single file.
 */
async function restoreFile(fid, uid, outPath) {
  // 1. Get the file's metadata, recipe, and check ownership
  const { rows: metaRows } = await pool.query(
    `SELECT f.fsize, s.block_list 
     FROM finfo f
     JOIN catalog c ON f.fid = c.fid
     JOIN snapshots s ON c.vid = s.snapshot_id
     WHERE c.fid = $1 AND f.uid = $2`,
    [fid, uid]
  );

  if (metaRows.length === 0) {
    console.warn(`Warning: File with fid ${fid} has no data. Skipping.`);
    return;
  }

  const { fsize, block_list } = metaRows[0];
  const restoredBlocks = [];

  // 2. Decryption Loop
  for (const hash of block_list) {
    const { rows: blockRows } = await pool.query(
      `SELECT iv, auth_tag, encrypted_content 
       FROM VAULT_LEDGER WHERE block_hash = $1`,
      [hash]
    );

    if (blockRows.length === 0) {
      throw new Error(`Data corruption: block ${hash} not found in vault.`);
    }

    const { iv, auth_tag, encrypted_content } = blockRows[0];
    const decipher = crypto.createDecipheriv(ALGORITHM, MASTER_KEY, iv);
    decipher.setAuthTag(auth_tag);
    const decryptedBlock = Buffer.concat([
      decipher.update(encrypted_content),
      decipher.final(),
    ]);
    restoredBlocks.push(decryptedBlock);
  }

  // 3. Rebuild and Write File
  const data = Buffer.concat(restoredBlocks);
  await fs.promises.writeFile(outPath, data.subarray(0, fsize));
}
