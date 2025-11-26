import pkg from "pg";
const { Pool } = pkg;

// set PGURL in your shell or hardcode below
const PGURL = process.env.PGURL || "postgres://app:app@localhost:5432/rubriklite?sslmode=disable";

export const pool = new Pool({
  connectionString: PGURL,
  max: 5
});
