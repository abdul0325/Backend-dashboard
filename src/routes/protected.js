import express from "express";
import { authMiddleware, adminMiddleware } from "../middleware/auth.js";

const router = express.Router();

// Accessible by both users & admins
router.get("/profile", authMiddleware, (req, res) => {
  res.json({
    message: `Welcome ${req.user.email}`,
    role: req.user.role,
    isAdmin: req.user.isAdmin,
  });
});

// Admin-only route
router.get("/dashboard", authMiddleware, adminMiddleware, (req, res) => {
  res.json({
    message: "Welcome Admin, this is the dashboard",
    admin: req.user.email,
  });
});

export default router;
