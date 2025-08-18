import { Client } from "pg"; // Importing the pg module for PostgreSQL client

const client = new Client({
  user: "bob", // Hardcoded database user
  host: "database.server.com",
  database: "mydb",
  password: "correct-horse-battery-staple", // Hardcoded password
  port: 3211,
});

client
  .connect()
  .then(() => alert("Connected successfully"))
  .catch(() => alert("Connection error"));
