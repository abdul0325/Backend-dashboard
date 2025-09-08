import mongoose from "mongoose";

const userSchema = new mongoose.Schema(
  {
    username: {
      type: String,
      required: true,
      trim: true,
    },
    email: {
      type: String,
      required: true,
      unique: true,
      lowercase: true,
    },
    password: {
      type: String,
      required: true,
      minlength: 6,
    },
    role: {
      type: String,
      enum: ["user", "admin"],
      default: "user",
    },

    // Tokens
    refreshTokens: [String],

    // Password reset
    resetPasswordToken: String,
    resetPasswordExpires: Date,
    passwordChangedAt: Date,

    // Email verification on signup
    isVerified: { type: Boolean, default: false },
    otp: { type: String },
    otpExpires: { type: Date },

    // ✨ New fields for email change
    pendingEmail: { type: String },
    emailChangeOtp: { type: String },
    emailChangeOtpExpiry: { type: Date },
  },
  { timestamps: true }
);

export default mongoose.model("User", userSchema);
