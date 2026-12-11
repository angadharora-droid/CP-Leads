import test from 'node:test';
import assert from 'node:assert/strict';
import bcrypt from 'bcryptjs';
import mongoose from 'mongoose';

import User from '../src/models/User.js';
import RefreshToken from '../src/models/RefreshToken.js';
import AuditLog from '../src/models/AuditLog.js';
import { loginSchema } from '../src/validation/auth.validation.js';
import { createUserSchema, updateUserSchema } from '../src/validation/user.validation.js';
import { login } from '../src/services/auth.service.js';
import { createUser, updateUser } from '../src/services/user.service.js';

/*
 * The owner: people may sign in with a login ID as well, "a login ID set per
 * user" by an admin. Every model call below is stubbed; nothing here ever
 * reaches a database (an unstubbed call fails at once instead of waiting).
 */
mongoose.set('bufferCommands', false);

const id = (n) => String(n).padStart(24, '0');
const PIN = '482915';
const HASH = bcrypt.hashSync(PIN, 4);
const TAKEN = 'That login ID is already taken.';

/** An existing account, as if loaded from the database. */
function stored(fields = {}) {
  const user = User.hydrate({
    _id: id(1),
    name: 'Rakesh Kumar',
    email: 'rakesh@hotel-mail.in',
    passwordHash: HASH,
    role: 'sales_exec',
    phone: null,
    isActive: true,
    failedAttempts: 0,
    lockedUntil: null,
    ...fields,
  });
  user.save = async () => user;
  return user;
}

const quietAudit = (t) => t.mock.method(AuditLog, 'create', async () => ({}));

function sessionStubs(t) {
  t.mock.method(RefreshToken, 'create', async (doc) => doc);
  return quietAudit(t);
}

/** What the sign-in route hands the service after validation. */
const signIn = (typed, password = PIN) => ({
  ...loginSchema.parse({ identifier: typed, password }),
  req: {},
});

const newUser = (extra = {}) =>
  createUserSchema.parse({
    name: 'Ravi Sharma',
    email: 'ravi@hotel-mail.in',
    password: PIN,
    ...extra,
  });

test('a login ID is 3-30 small letters, digits, dot, dash or underscore, starting with a letter', () => {
  for (const ok of ['rakesh.k', 'Rakesh.K', '  ravi_s-2 ', 'abc', 'a'.repeat(30)]) {
    assert.equal(createUserSchema.safeParse({ name: 'Ravi', email: 'r@hotel-mail.in', password: PIN, loginId: ok }).success, true, ok);
  }
  assert.equal(newUser({ loginId: ' Rakesh.K ' }).loginId, 'rakesh.k');

  for (const bad of ['ab', '1rakesh', '.rakesh', 'rakesh k', 'rakesh@k', 'raké', 'a'.repeat(31), '98765 43210']) {
    const result = createUserSchema.safeParse({ name: 'Ravi', email: 'r@hotel-mail.in', password: PIN, loginId: bad });
    assert.equal(result.success, false, bad);
    assert.equal(
      result.error.flatten().fieldErrors.loginId[0],
      'Login ID: 3 to 30 letters, numbers, dots, dashes or underscores, starting with a letter (for example rakesh.k).',
      bad
    );
    assert.equal(updateUserSchema.safeParse({ loginId: bad }).success, false, bad);
  }

  // Optional: left out means none; an empty box means none / clear it.
  assert.equal(newUser().loginId, undefined);
  assert.equal(newUser({ loginId: '  ' }).loginId, null);
  assert.equal(updateUserSchema.parse({ loginId: '' }).loginId, null);
  assert.equal(updateUserSchema.parse({ loginId: ' Ravi.S ' }).loginId, 'ravi.s');
});

test('the sign-in box takes an email, a phone number or a login ID', () => {
  assert.equal(loginSchema.parse({ identifier: ' Rakesh.K ', password: PIN }).identifier, 'rakesh.k');
  assert.equal(loginSchema.parse({ identifier: 'Rakesh@Hotel-Mail.in', password: PIN }).identifier, 'rakesh@hotel-mail.in');
  assert.equal(loginSchema.parse({ identifier: '+91 98765 43210', password: PIN }).identifier, '+91 98765 43210');

  for (const bad of ['', 'ab', '12345', 'rakesh k', '1rakesh', 'rakesh@']) {
    assert.equal(loginSchema.safeParse({ identifier: bad, password: PIN }).success, false, bad);
  }
  const junk = loginSchema.safeParse({ identifier: 'rakesh k', password: PIN });
  assert.equal(junk.error.flatten().fieldErrors.identifier[0], 'Enter a valid email address, phone number or login ID');
});

test('a user signs in with their login ID, typed in any case', async (t) => {
  const user = stored({ loginId: 'rakesh.k' });
  const findOne = t.mock.method(User, 'findOne', async (q) => (q.loginId === 'rakesh.k' ? user : null));
  const audit = sessionStubs(t);

  for (const typed of ['rakesh.k', 'Rakesh.K', ' RAKESH.K ']) {
    const out = await login(signIn(typed));
    assert.equal(out.user, user, typed);
    assert.ok(out.accessToken && out.refreshToken, typed);
  }
  for (const call of findOne.mock.calls) {
    assert.deepEqual(call.arguments[0], { loginId: 'rakesh.k' });
  }
  // The service lowercases too, whatever reaches it.
  await login({ identifier: 'RAKESH.K', password: PIN, req: {} });
  assert.deepEqual(findOne.mock.calls.at(-1).arguments[0], { loginId: 'rakesh.k' });

  const lastAudit = audit.mock.calls.at(-1).arguments[0];
  assert.equal(lastAudit.action, 'login_success');
  assert.ok(user.lastLoginAt instanceof Date);
});

test('email and phone sign-in work as before', async (t) => {
  const user = stored({ loginId: 'rakesh.k' });
  const findOne = t.mock.method(User, 'findOne', async (q) => (q.email === 'rakesh@hotel-mail.in' ? user : null));
  const admin = stored({ _id: id(2), role: 'admin', email: 'boss@hotel-mail.in', phone: '+91 98765 43210' });
  const find = t.mock.method(User, 'find', async () => [admin]);
  sessionStubs(t);

  const byEmail = await login(signIn('Rakesh@Hotel-Mail.in'));
  assert.equal(byEmail.user, user);
  assert.deepEqual(findOne.mock.calls[0].arguments[0], { email: 'rakesh@hotel-mail.in' });

  const byPhone = await login(signIn('98765-43210'));
  assert.equal(byPhone.user, admin);
  // Phone sign-in still only looks at admin accounts.
  assert.deepEqual(find.mock.calls[0].arguments[0], { role: 'admin', phone: { $ne: null } });
  assert.equal(findOne.mock.callCount(), 1, 'a phone number is never looked up as a login ID');
});

test('a wrong login ID gets the same answer as a wrong email; wrong PINs still count', async (t) => {
  const user = stored({ loginId: 'rakesh.k' });
  t.mock.method(User, 'findOne', async (q) => (q.loginId === 'rakesh.k' ? user : null));
  const audit = quietAudit(t);
  const invalid = (err) =>
    err.statusCode === 401 && err.code === 'INVALID_CREDENTIALS' && err.message === 'Invalid credentials';

  await assert.rejects(login(signIn('nobody.here')), invalid);
  await assert.rejects(login(signIn('nobody@hotel-mail.in')), invalid);
  assert.deepEqual(
    { method: audit.mock.calls[0].arguments[0].meta.method, reason: audit.mock.calls[0].arguments[0].meta.reason },
    { method: 'loginId', reason: 'no_such_user' }
  );

  await assert.rejects(login(signIn('Rakesh.K', '000111')), invalid);
  assert.equal(user.failedAttempts, 1);

  user.isActive = false;
  await assert.rejects(login(signIn('rakesh.k')), invalid);
});

test('a login ID already in use is refused, on create and on edit', async (t) => {
  quietAudit(t);
  const other = stored({ _id: id(9), email: 'other@hotel-mail.in', loginId: 'rakesh.k' });
  const findOne = t.mock.method(User, 'findOne', async (q) => (q.loginId === 'rakesh.k' ? other : null));
  const create = t.mock.method(User, 'create', async (doc) => new User(doc));
  const taken = (err) => err.statusCode === 409 && err.code === 'LOGIN_ID_TAKEN' && err.message === TAKEN;

  await assert.rejects(createUser(newUser({ loginId: 'Rakesh.K' }), {}), taken);
  assert.equal(create.mock.callCount(), 0);

  const target = stored({ _id: id(3), email: 'ravi@hotel-mail.in', loginId: 'ravi.s' });
  target.save = async () => assert.fail('a refused login ID must not be saved');
  t.mock.method(User, 'findById', async () => target);
  await assert.rejects(updateUser(id(3), updateUserSchema.parse({ loginId: 'RAKESH.K' }), {}), taken);
  const check = findOne.mock.calls.at(-1).arguments[0];
  assert.equal(check.loginId, 'rakesh.k');
  assert.equal(String(check._id.$ne), id(3), 'the account being edited is not counted against itself');
  assert.equal(target.loginId, 'ravi.s');

  // Keeping one's own login ID (any case) is not a clash and saves nothing.
  const before = findOne.mock.callCount();
  await updateUser(id(3), updateUserSchema.parse({ loginId: 'Ravi.S' }), {});
  assert.equal(findOne.mock.callCount(), before);
});

test('two saves racing for one login ID: the unique index answer reads the same', async (t) => {
  quietAudit(t);
  t.mock.method(User, 'findOne', async () => null);
  const dupLoginId = Object.assign(new Error('E11000 duplicate key error index: loginId_1'), {
    name: 'MongoServerError',
    code: 11000,
    keyPattern: { loginId: 1 },
    keyValue: { loginId: 'rakesh.k' },
  });
  const dupEmail = Object.assign(new Error('E11000 duplicate key error index: email_1'), {
    name: 'MongoServerError',
    code: 11000,
    keyPattern: { email: 1 },
    keyValue: { email: 'ravi@hotel-mail.in' },
  });

  const create = t.mock.method(User, 'create', async () => { throw dupLoginId; });
  await assert.rejects(
    createUser(newUser({ loginId: 'rakesh.k' }), {}),
    (err) => err.statusCode === 409 && err.code === 'LOGIN_ID_TAKEN' && err.message === TAKEN
  );
  create.mock.mockImplementation(async () => { throw dupEmail; });
  await assert.rejects(createUser(newUser(), {}), (err) => err === dupEmail, 'other duplicates keep the usual handling');

  const target = stored({ _id: id(3), email: 'ravi@hotel-mail.in' });
  target.save = async () => { throw dupLoginId; };
  t.mock.method(User, 'findById', async () => target);
  await assert.rejects(
    updateUser(id(3), updateUserSchema.parse({ loginId: 'rakesh.k' }), {}),
    (err) => err.statusCode === 409 && err.message === TAKEN
  );
});

test('an admin sets, changes and clears a login ID; none is never stored as empty or null', async (t) => {
  const audit = quietAudit(t);
  t.mock.method(User, 'findOne', async () => null);

  // Create: with one, and without one (the field is left out entirely).
  const create = t.mock.method(User, 'create', async (doc) => new User(doc));
  const made = await createUser(newUser({ loginId: ' Ravi.S ' }), {});
  assert.equal(made.loginId, 'ravi.s');
  await createUser(newUser({ email: 'asha@hotel-mail.in', loginId: '' }), {});
  await createUser(newUser({ email: 'meera@hotel-mail.in' }), {});
  assert.equal('loginId' in create.mock.calls[1].arguments[0], false);
  assert.equal('loginId' in create.mock.calls[2].arguments[0], false);
  assert.equal('loginId' in new User(create.mock.calls[2].arguments[0]).toObject(), false);

  let current;
  let changes;
  t.mock.method(User, 'findById', async () => current);
  const edit = async (fields, loginId) => {
    current = stored({ _id: id(3), email: 'ravi@hotel-mail.in', ...fields });
    changes = null;
    current.save = async () => { changes = current.getChanges(); return current; };
    return updateUser(id(3), updateUserSchema.parse({ loginId }), {});
  };

  // Set.
  await edit({}, 'Ravi.S');
  assert.equal(current.loginId, 'ravi.s');
  assert.deepEqual(changes.$set, { loginId: 'ravi.s' });

  // Change.
  await edit({ loginId: 'ravi.s' }, 'ravi.sharma');
  assert.deepEqual(changes.$set, { loginId: 'ravi.sharma' });

  // Clear: the field is removed from the record, not set to '' or null.
  await edit({ loginId: 'ravi.s' }, '');
  assert.equal(current.loginId, undefined);
  assert.equal(changes.$set, undefined);
  assert.ok(changes.$unset && 'loginId' in changes.$unset);
  assert.deepEqual(audit.mock.calls.at(-1).arguments[0].meta, { changes: { loginId: null } });

  // Clearing when there is none changes nothing.
  await edit({}, '');
  assert.equal(changes, null);
});

test('the unique index only covers accounts that have a login ID; the list shows it', () => {
  const [, options] = User.schema.indexes().find(([fields]) => fields.loginId === 1);
  assert.equal(options.unique, true);
  assert.deepEqual(options.partialFilterExpression, { loginId: { $gt: '' } });
  assert.equal(options.sparse, undefined);

  assert.equal(new User({ name: 'Ravi', email: 'r@hotel-mail.in', passwordHash: HASH, loginId: ' Ravi.S ' }).loginId, 'ravi.s');
  const json = stored({ loginId: 'rakesh.k' }).toJSON();
  assert.equal(json.loginId, 'rakesh.k');
  assert.equal(json.passwordHash, undefined);
});
