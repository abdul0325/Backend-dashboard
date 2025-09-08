import dotenv from "dotenv";
dotenv.config();

import express from "express";
import mongoose from "mongoose";
import cookieParser from "cookie-parser";

const PORT = process.env.PORT || 5000;

const app = express();

app.use(express.json());
app.use(cookieParser());

//  Import routes *after* dotenv is loaded
import("./routes/auth.js").then(({ default: authRoutes }) => {
  app.use("/api/auth", authRoutes);
});

import("./routes/protected.js").then(({ default: protectedRoutes }) => {
  app.use("/api/protected", protectedRoutes);
});

// MongoDB Connection
mongoose
  .connect(process.env.MONGO_URI)
  .then(() => console.log(` MongoDB Connected`))
  .catch((err) => console.error(" DB Error:", err));

mongoose.connection.on("connected", () => {
  console.log(` Connected to MongoDB database: ${mongoose.connection.name}`);
});

app.get("/", (req, res) => {
  res.send("hello");
});

app.listen(PORT, () => {
  console.log(`The server is listening on the PORT http://localhost:${PORT}`);
});
