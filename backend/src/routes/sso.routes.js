import { Router } from 'express';

import asyncHandler from '../utils/asyncHandler.js';
import { directoryGuard } from '../utils/ssoClient.js';
import User from '../models/User.js';

const router = Router();

// User directory for the central sign-on admin screen (account matching).
// `id` is the Mongo _id the /api/auth/sso route looks users up by. Only
// reachable with the shared secret; never exposes password hashes.
router.get(
  '/users',
  directoryGuard,
  asyncHandler(async (_req, res) => {
    const users = await User.find({}, { name: 1, email: 1, role: 1 })
      .sort({ createdAt: 1 })
      .lean();
    return res.json(
      users.map((u) => ({
        id: String(u._id),
        name: u.name,
        email: u.email,
        role: u.role,
      }))
    );
  })
);

export default router;
