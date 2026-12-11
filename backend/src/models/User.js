import mongoose from 'mongoose';
import bcrypt from 'bcryptjs';

const { Schema, model } = mongoose;

// Personal sending mailbox (the exec's official email ID). When linked,
// client emails go out from this account instead of the shared SMTP_* one.
// The mailbox password is stored encrypted (utils/mailCrypto.js).
const emailSenderSchema = new Schema(
  {
    email: { type: String, trim: true, lowercase: true },
    host: { type: String, trim: true },
    port: { type: Number, default: 465 },
    secure: { type: Boolean, default: true },
    passEnc: { type: String },
    linkedAt: { type: Date, default: Date.now },
  },
  { _id: false }
);

const userSchema = new Schema(
  {
    name: { type: String, required: true, trim: true },
    email: {
      type: String,
      required: true,
      unique: true,
      lowercase: true,
      trim: true,
      index: true,
    },
    passwordHash: { type: String, required: true },
    // Optional contact number; lets admins sign in by phone (matched on the
    // last 10 digits, so stored formatting/country code doesn't matter).
    phone: { type: String, trim: true, default: null },
    // Optional sign-in name set by an admin (e.g. "rakesh.k"). Stored
    // lowercase and left unset (never '' or null) when the user has none, so
    // the unique index below only covers accounts that have one.
    loginId: { type: String, trim: true, lowercase: true },
    role: {
      type: String,
      enum: ['admin', 'sales_exec'],
      default: 'sales_exec',
    },
    isActive: { type: Boolean, default: true },
    lastLoginAt: { type: Date },
    // Wrong-try lockout: 5 wrong PINs/passwords in a row lock sign-in for a
    // few minutes. Kept on the record (not in memory) so it holds across
    // server instances.
    failedAttempts: { type: Number, default: 0 },
    lockedUntil: { type: Date, default: null },
    emailSender: { type: emailSenderSchema, default: undefined },
  },
  { timestamps: true }
);

// Unique only among accounts that have a login ID (works on MongoDB and
// Amazon DocumentDB).
userSchema.index(
  { loginId: 1 },
  { unique: true, partialFilterExpression: { loginId: { $gt: '' } } }
);

userSchema.methods.comparePassword = function comparePassword(plain) {
  return bcrypt.compare(plain, this.passwordHash);
};

userSchema.set('toJSON', {
  virtuals: true,
  transform(_doc, ret) {
    delete ret.passwordHash;
    delete ret.failedAttempts;
    delete ret.lockedUntil;
    if (ret.emailSender) delete ret.emailSender.passEnc;
    delete ret.__v;
    return ret;
  },
});

const User = model('User', userSchema);

export default User;
