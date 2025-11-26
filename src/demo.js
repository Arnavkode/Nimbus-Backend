#!/usr/bin/env node

import { saveUser, saveDirectory, restoreBackup } from "./vault.js";

// set PGURL in shell: export PGURL="postgres://app:pass@localhost:5432/yourdb?sslmode=disable"
async function main() {
  // The first argument is now the command (e.g., "save" or "restore")
  const command = process.argv[2];

  // --- USAGE GUIDES ---
  const usage = () => {
    console.error("Usage: node src/demo.js <command> [args]");
    console.error("\nCommands:");
    console.error("  save <file_path> [uid]");
    console.error("  restore <vid> <out_path>");
    process.exit(1);
  };

  if(command === "user"){
  	const username = process.argv[3];
  	const password = process.argv[4];
  	console.log("Saving to db...");
  	await saveUser(username, password);
 }

  // --- SAVE LOGIC ---
  if (command === "save") {
    const path = process.argv[3];
    const username = process.argv[4]; // uid is now the 4th arg
    
    if (!path) {
      console.error("Error: Missing <file_path> for 'save' command.");
      usage();
    }

    console.log(`Saving ${path} for user : ${username}...`);
    const { fid, vid, cid, sha256, size } = await saveDirectory(path, username);
    console.log("✅ File saved!");
    console.log("Saved:", { fid, vid, cid, sha256, size });
    console.log("\nTo restore, use this command:");
    console.log(`node src/demo.js restore ${vid} ./restored_${fid}.out`);

  // --- RESTORE LOGIC ---
  } else if (command === "restore") {
  const username = process.argv[3];
  const password = process.argv[4];
  const fid = Number(process.argv[5]);
  
  const outDirectory = process.argv[6] || null;
    
    

    if (!fid || !username || !password) {
      console.error("Error: Missing <vid> or <username> or <password> for 'restore' command.");
      usage();
    }
    
    console.log(`Restoring vid ${fid} for user ${username}...`);
    const r = await restoreBackup(username, password, fid, outDirectory);
    console.log(`✅ Restored to (${r.bytes} bytes)`);

  // --- NO COMMAND ---
  } else {
    console.error("Error: No command specified.");
    usage();
  }
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
