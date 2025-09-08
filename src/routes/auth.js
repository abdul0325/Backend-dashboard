import express from "express";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import crypto from "crypto";
import User from "../models/User.js";
import { authMiddleware, adminMiddleware } from "../middleware/auth.js";
import RefreshToken from "../models/refreshToken.js";
import authenticate from "../middleware/authenticate.js";
import { sendEmail } from "../utils/sendEmail.js";
import { forgotPassword } from "../controllers/authController.js";

const router = express.Router();

// Admin Signup API (protected route)
router.post(
  "/admin/signup",
  authMiddleware,
  adminMiddleware,
  async (req, res) => {
    try {
      const { username, email, password } = req.body;

      const existingUser = await User.findOne({ email });
      if (existingUser)
        return res
          .status(400)
          .json({ message: "Admin with this email already exists" });

      const hashedPassword = await bcrypt.hash(password, 10);

      const admin = new User({
        username,
        email,
        password: hashedPassword,
        role: "admin",
      });
      await admin.save();

      res.status(201).json({ message: "Admin created successfully" });
    } catch (error) {
      console.error("Error:", error); // log full error in terminal
      res.status(500).json({ message: "Server error", error: error.message });
    }
  }
);

// User Signup API with Email OTP
router.post("/signup", async (req, res) => {
  try {
    const { username, email, password } = req.body;

    // 1. Check if user exists
    const existingUser = await User.findOne({ email });
    if (existingUser)
      return res.status(400).json({ message: "User already exists" });

    // 2. Hash password
    const hashedPassword = await bcrypt.hash(password, 10);

    // 3. Generate OTP
    const otp = Math.floor(100000 + Math.random() * 900000).toString();

    // 4. Create user with OTP (unverified)
    const user = new User({
      username,
      email,
      password: hashedPassword,
      role: "user",
      isVerified: false,
      otp,
      otpExpires: Date.now() + 10 * 60 * 1000 // 10 minutes
    });
    await user.save();

    // 5. Send OTP via email
    await sendEmail({
      to: user.email,
      subject: "Verify your email - OTP",
      text: `Your OTP is: ${otp}`,
      html: `<h2>Email Verification</h2>
             <p>Your OTP is <b>${otp}</b></p>
             <p>This OTP will expire in 10 minutes.</p>`
    });

    res.status(201).json({
      message: "User registered. Please check your email for OTP to verify your account."
    });
  } catch (error) {
    console.error(" Signup Error:", error);
    res.status(500).json({ message: "Server error", error: error.message });
  }
});



// Verify OTP
router.post("/verify-otp", async (req, res) => {
  try {
    const { email, otp } = req.body;

    // 1. Find user
    const user = await User.findOne({ email });
    if (!user) return res.status(404).json({ message: "User not found" });

    // 2. Check OTP validity
    if (user.otp !== otp || user.otpExpires < Date.now()) {
      return res.status(400).json({ message: "Invalid or expired OTP" });
    }

    // 3. Mark as verified
    user.isVerified = true;
    user.otp = undefined;
    user.otpExpires = undefined;
    await user.save();

    res.json({ message: "Email verified successfully. You can now log in." });
  } catch (error) {
    console.error(" Verify OTP Error:", error);
    res.status(500).json({ message: "Server error while verifying OTP" });
  }
});



// Resend OTP
router.post("/resend-otp", async (req, res) => {
  try {
    const { email } = req.body;

    // 1. Find user
    const user = await User.findOne({ email });
    if (!user) return res.status(404).json({ message: "User not found" });

    // 2. If already verified, no need to resend
    if (user.isVerified) {
      return res.status(400).json({ message: "User already verified" });
    }

    // 3. Generate new OTP
    const otp = Math.floor(100000 + Math.random() * 900000).toString(); // 6 digit
    user.otp = otp;
    user.otpExpires = Date.now() + 10 * 60 * 1000; // 10 min
    await user.save();

    // 4. Send OTP via email
    await sendEmail({
      to: user.email,
      subject: "Resend Email Verification OTP",
      text: `Your OTP is: ${otp}`,
      html: `<h2>Email Verification</h2>
             <p>Your OTP is <b>${otp}</b></p>
             <p>It will expire in 10 minutes.</p>`
    });

    res.status(200).json({ message: "New OTP sent to your email" });
  } catch (error) {
    console.error(" Resend OTP Error:", error);
    res.status(500).json({ message: "Server error while resending OTP" });
  }
});


// Login for both admin and user
router.post("/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    // 1. Find user
    const user = await User.findOne({ email });
    if (!user)
      return res.status(400).json({ message: "Invalid email or password" });

    // 2. Check if verified
    if (!user.isVerified) {
      return res.status(403).json({ 
        message: "Email not verified. Please verify your email with OTP." 
      });
    }

    // 3. Compare password
    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch)
      return res.status(400).json({ message: "Invalid email or password" });

    const isAdmin = user.role === "admin";

    // 4. Generate tokens
    const accessToken = jwt.sign(
      { id: user._id, email: user.email, role: user.role, isAdmin },
      process.env.JWT_SECRET,
      { expiresIn: "15m" }
    );

    const refreshTokenValue = jwt.sign(
      { id: user._id },
      process.env.JWT_SECRET,
      { expiresIn: "7d" }
    );

    // 5. Save refresh token
    const refreshToken = new RefreshToken({
      token: refreshTokenValue,
      user: user._id,
      expiryDate: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000),
    });
    await refreshToken.save();

    // 6. Response
    res.status(200).json({
      message: "Login successful",
      accessToken,
      refreshToken: refreshTokenValue,
      user: {
        id: user._id,
        username: user.username,
        email: user.email,
        role: user.role,
        isAdmin,
      },
    });
  } catch (error) {
    console.error(" Error:", error);
    res.status(500).json({ message: "Server error", error: error.message });
  }
});



// Get My Profile (protected)
router.get("/profile", authenticate, async (req, res) => {
  try {
    const user = await User.findById(req.user.id).select(
      "-password -otp -otpExpires -resetPasswordToken -resetPasswordExpires -emailChangeOtp -emailChangeOtpExpiry"
    );

    if (!user) return res.status(404).json({ message: "User not found" });

    res.json({
      message: "Profile fetched successfully",
      user,
    });
  } catch (error) {
    console.error(" Profile Error:", error);
    res.status(500).json({ message: "Server error while fetching profile" });
  }
});




// Edit Profile (update username or request email change)
router.put("/profile", authenticate, async (req, res) => {
  try {
    const { username, email } = req.body;
    const user = await User.findById(req.user.id);

    if (!user) return res.status(404).json({ message: "User not found" });

    // Always allow username update directly
    if (username) user.username = username;

    // Email change requires verification
    if (email && email !== user.email) {
      const otp = Math.floor(100000 + Math.random() * 900000).toString();

      user.pendingEmail = email;
      user.emailChangeOtp = otp;
      user.emailChangeOtpExpiry = Date.now() + 10 * 60 * 1000; // 10 min
      await user.save();

      // Send OTP to the CURRENT registered email
      await sendEmail({
        to: user.email,
        subject: "Confirm your email change",
        text: `Your OTP for email change is: ${otp}`,
        html: `<p>Your OTP for email change is: <b>${otp}</b></p><p>It expires in 10 minutes.</p>`,
      });

      return res.json({
        message: "OTP sent to your current registered email. Verify to confirm email change.",
      });
    }

    // If only username was updated
    await user.save();
    res.json({ message: "Profile updated successfully", user });
  } catch (error) {
    console.error(" Error in profile update:", error);
    res.status(500).json({ message: "Server error", error: error.message });
  }
});





// Verify email change OTP
router.post("/verify-email-change", authenticate, async (req, res) => {
  try {
    const { otp } = req.body;
    const user = await User.findById(req.user.id);

    if (!user || !user.emailChangeOtp) {
      return res.status(400).json({ message: "No pending email change request" });
    }

    if (user.emailChangeOtp !== otp || Date.now() > user.emailChangeOtpExpiry) {
      return res.status(400).json({ message: "Invalid or expired OTP" });
    }

    // Apply the new email
    user.email = user.pendingEmail;
    user.pendingEmail = undefined;
    user.emailChangeOtp = undefined;
    user.emailChangeOtpExpiry = undefined;

    await user.save();

    res.json({ message: "Email updated successfully", email: user.email });
  } catch (error) {
    console.error(" Verify Email Change Error:", error);
    res.status(500).json({ message: "Server error", error: error.message });
  }
});



// Logout api for both admin and user
router.post("/logout", async (req, res) => {
  try {
    // Get refresh token from body or header
    const token = req.body.refreshToken || req.headers["x-refresh-token"];

    if (!token) {
      return res.status(400).json({ message: "No refresh token provided" });
    }

    // Delete refresh token from DB
    const deletedToken = await RefreshToken.findOneAndDelete({ token });

    if (!deletedToken) {
      return res
        .status(400)
        .json({ message: "Invalid or already logged out token" });
    }

    res.status(200).json({ message: "Logged out successfully" });
  } catch (err) {
    console.error(" Logout error:", err);
    res.status(500).json({ message: "Logout failed", error: err.message });
  }
});


// Change Password (secure way with refresh token invalidation)

router.post("/change-password", authenticate, async (req, res) => {
  try {
    const { currentPassword, newPassword } = req.body;

    // 1. Input validation
    if (!currentPassword || !newPassword) {
      return res.status(400).json({ message: "Current and new password are required" });
    }

    // 2. Find the user from token
    const user = await User.findById(req.user.id);
    if (!user) {
      return res.status(404).json({ message: "User not found" });
    }

    // 3. Verify old password
    const isMatch = await bcrypt.compare(currentPassword, user.password);
    if (!isMatch) {
      return res.status(400).json({ message: "Current password is incorrect" });
    }

    // 4. Hash new password
    const salt = await bcrypt.genSalt(10);
    user.password = await bcrypt.hash(newPassword, salt);

    // 5. Save new password
    await user.save();

    // 6. Invalidate all refresh tokens (logout from all devices)
    await RefreshToken.deleteMany({ user: user._id });

    // 7. Clear refreshToken cookie if exists
    res.clearCookie("refreshToken", {
      httpOnly: true,
      secure: true,
      sameSite: "strict",
    });

    // 8. Return response
    res.status(200).json({
      message:
        "Password changed successfully. You have been logged out from all devices. Please log in again with your new password.",
    });
  } catch (error) {
    console.error(" Change Password Error:", error);
    res.status(500).json({ message: "Server error while changing password" });
  }
});


/**
 * 1. Forgot Password → send reset email
 */
router.post("/forgot-password", async (req, res) => {
  try {
    const { email } = req.body;
    const user = await User.findOne({ email });
    if (!user) return res.status(400).json({ message: "User not found" });

    const resetToken = crypto.randomBytes(32).toString("hex");
    user.resetPasswordToken = resetToken;
    user.resetPasswordExpires = Date.now() + 15 * 60 * 1000; // 15 min
    await user.save();

    const resetUrl = `${process.env.FRONTEND_URL}/reset-password?token=${resetToken}`;

    await sendEmail({
  to: email,
  subject: "Reset your password",
  text: `Click below to reset your password: ${resetUrl}`,
  html: `<p>Click below to reset your password:</p>
         <a href="${resetUrl}">${resetUrl}</a>`,
});

    res.json({ message: "Password reset email sent" });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

/**
 * 2. Reset Password → with token
 */
router.post("/reset-password", async (req, res) => {
  try {
    const { token, newPassword } = req.body;

    const user = await User.findOne({
      resetPasswordToken: token,
      resetPasswordExpires: { $gt: Date.now() }, // not expired
    });

    if (!user) return res.status(400).json({ message: "Invalid or expired token" });

    const salt = await bcrypt.genSalt(10);
    user.password = await bcrypt.hash(newPassword, salt);

    // Invalidate tokens
    user.refreshTokens = [];
    user.passwordChangedAt = Date.now();

    // clear reset fields
    user.resetPasswordToken = undefined;
    user.resetPasswordExpires = undefined;

    await user.save();

    res.json({ message: "Password updated successfully. Please log in again." });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

export default router;
