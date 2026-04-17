require('dotenv').config();
const express    = require('express');
const cors       = require('cors');
const Stripe     = require('stripe');
const Database   = require('better-sqlite3');
const rateLimit  = require('express-rate-limit');
const crypto     = require('crypto');
const path       = require('path');

const app    = express();
const stripe = Stripe(process.env.STRIPE_SECRET_KEY);
const PORT   = process.env.PORT || 3456;

// ── Database ─────────────────────────────────────────────────────────────────
const db = new Database(path.join(__dirname, 'hbucks.db'));
db.pragma('journal_mode = WAL');
db.exec(`
  CREATE TABLE IF NOT EXISTS balances (
    uuid      TEXT PRIMARY KEY,
    ign       TEXT NOT NULL,
    balance   INTEGER NOT NULL DEFAULT 0,
    updated   INTEGER NOT NULL DEFAULT (unixepoch())
  );
  CREATE TABLE IF NOT EXISTS transactions (
    id         TEXT    PRIMARY KEY,
    uuid       TEXT    NOT NULL,
    ign        TEXT    NOT NULL,
    type       TEXT    NOT NULL,   -- 'purchase' | 'grant' | 'spend' | 'refund'
    amount     INTEGER NOT NULL,   -- positive = credit, negative = debit
    ref        TEXT,               -- Stripe payment_intent id or admin note
    granted_by TEXT,               -- UUID of admin/owner for grant transactions
    ts         INTEGER NOT NULL DEFAULT (unixepoch())
  );
  CREATE TABLE IF NOT EXISTS pending_checkouts (
    session_id TEXT PRIMARY KEY,
    uuid       TEXT NOT NULL,
    ign        TEXT NOT NULL,
    bucks      INTEGER NOT NULL,
    ts         INTEGER NOT NULL DEFAULT (unixepoch())
  );
`);

// ── Helpers ───────────────────────────────────────────────────────────────────
const ownerUuids = (process.env.OWNER_UUIDS || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
const adminUuids = (process.env.ADMIN_UUIDS || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
const INTERNAL_SECRET = process.env.INTERNAL_SECRET || 'changeme';

function isStaff(uuid) {
  const u = (uuid || '').toLowerCase().replace(/-/g,'');
  return ownerUuids.includes(u) || adminUuids.includes(u);
}
function isOwner(uuid) {
  return ownerUuids.includes((uuid || '').toLowerCase().replace(/-/g,''));
}

function getBalance(uuid) {
  const row = db.prepare('SELECT balance FROM balances WHERE uuid=?').get(uuid);
  return row ? row.balance : 0;
}

function ensureAccount(uuid, ign) {
  db.prepare(`
    INSERT INTO balances (uuid, ign, balance, updated) VALUES (?,?,0,unixepoch())
    ON CONFLICT(uuid) DO UPDATE SET ign=excluded.ign, updated=unixepoch()
  `).run(uuid, ign);
}

function credit(uuid, ign, amount, type, ref, grantedBy) {
  ensureAccount(uuid, ign);
  db.prepare('UPDATE balances SET balance=balance+?, updated=unixepoch() WHERE uuid=?').run(amount, uuid);
  db.prepare('INSERT INTO transactions (id,uuid,ign,type,amount,ref,granted_by) VALUES (?,?,?,?,?,?,?)')
    .run(crypto.randomUUID(), uuid, ign, type, amount, ref||null, grantedBy||null);
}

function debit(uuid, ign, amount, type, ref) {
  const bal = getBalance(uuid);
  if (bal < amount) return { success: false, error: 'Insufficient H-Bucks' };
  ensureAccount(uuid, ign);
  db.prepare('UPDATE balances SET balance=balance-?, updated=unixepoch() WHERE uuid=?').run(amount, uuid);
  db.prepare('INSERT INTO transactions (id,uuid,ign,type,amount,ref,granted_by) VALUES (?,?,?,?,?,?,?)')
    .run(crypto.randomUUID(), uuid, ign, type, -amount, ref||null, null);
  return { success: true, newBalance: getBalance(uuid) };
}

// ── Parse packages from env ────────────────────────────────────────────────────
const PACKAGES = [];
for (const [key, val] of Object.entries(process.env)) {
  if (!key.startsWith('PACKAGE_')) continue;
  const [cents, bucks] = val.split(':').map(Number);
  const id = key.replace('PACKAGE_','').toLowerCase();
  PACKAGES.push({ id, cents, bucks, label: `${bucks} H-Bucks`, price: `$${(cents/100).toFixed(2)}` });
}

// ── Middleware ────────────────────────────────────────────────────────────────
app.use(cors({ origin: '*' }));

// Stripe webhook MUST use raw body — register before express.json()
app.post('/webhook/stripe',
  express.raw({ type: 'application/json' }),
  handleStripeWebhook
);

app.use(express.json());

// Rate limiting for public endpoints
const limiter = rateLimit({ windowMs: 60_000, max: 60, standardHeaders: true });
app.use(limiter);

// Internal auth middleware — requires X-Horn-Secret header
function requireInternal(req, res, next) {
  if (req.headers['x-horn-secret'] !== INTERNAL_SECRET) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  next();
}

// ── Routes ────────────────────────────────────────────────────────────────────

// GET /balance/:uuid — get H-Bucks balance
app.get('/balance/:uuid', requireInternal, (req, res) => {
  const uuid = req.params.uuid.replace(/-/g,'').toLowerCase();
  res.json({ uuid, balance: getBalance(uuid) });
});

// GET /packages — list purchasable packages
app.get('/packages', requireInternal, (req, res) => {
  res.json({ packages: PACKAGES });
});

// POST /checkout — create a Stripe Checkout session
// Body: { uuid, ign, packageId }
app.post('/checkout', requireInternal, async (req, res) => {
  const { uuid, ign, packageId } = req.body;
  if (!uuid || !ign || !packageId) return res.status(400).json({ error: 'Missing fields' });

  const pkg = PACKAGES.find(p => p.id === packageId);
  if (!pkg) return res.status(400).json({ error: 'Unknown package' });

  try {
    const session = await stripe.checkout.sessions.create({
      payment_method_types: ['card'],
      line_items: [{
        price_data: {
          currency: 'usd',
          product_data: {
            name: `${pkg.bucks} H-Bucks`,
            description: `Horn Client in-game currency — ${pkg.bucks} H-Bucks for ${pkg.price}`,
            images: [],
          },
          unit_amount: pkg.cents,
        },
        quantity: 1,
      }],
      mode: 'payment',
      // These URLs are shown in the browser after payment
      success_url: 'https://hornclient.com/payment/success?session_id={CHECKOUT_SESSION_ID}',
      cancel_url:  'https://hornclient.com/payment/cancel',
      metadata: { uuid, ign, bucks: String(pkg.bucks) },
    });

    // Store pending checkout so we can match on webhook
    db.prepare('INSERT OR REPLACE INTO pending_checkouts (session_id,uuid,ign,bucks) VALUES (?,?,?,?)')
      .run(session.id, uuid, ign, pkg.bucks);

    res.json({ url: session.url, sessionId: session.id });
  } catch (e) {
    console.error('[HBucks] Stripe error:', e.message);
    res.status(500).json({ error: 'Stripe error: ' + e.message });
  }
});

// POST /grant — admin/owner grants H-Bucks to a player
// Body: { grantorUuid, grantorIgn, targetUuid, targetIgn, amount, note }
app.post('/grant', requireInternal, (req, res) => {
  const { grantorUuid, grantorIgn, targetUuid, targetIgn, amount, note } = req.body;

  if (!grantorUuid || !targetUuid || !amount) {
    return res.status(400).json({ error: 'Missing fields' });
  }
  if (!isStaff(grantorUuid)) {
    return res.status(403).json({ error: 'Only admins and owners can grant H-Bucks' });
  }
  if (typeof amount !== 'number' || amount < 1 || amount > 100000) {
    return res.status(400).json({ error: 'Amount must be 1–100000' });
  }

  credit(
    targetUuid.replace(/-/g,'').toLowerCase(),
    targetIgn || targetUuid,
    amount,
    'grant',
    note || `Granted by ${grantorIgn}`,
    grantorUuid
  );

  console.log(`[HBucks] ${grantorIgn} granted ${amount} H-Bucks to ${targetIgn}`);
  res.json({ success: true, newBalance: getBalance(targetUuid.replace(/-/g,'').toLowerCase()) });
});

// POST /spend — deduct H-Bucks when a player buys something from the store
// Body: { uuid, ign, amount, itemId, itemName }
app.post('/spend', requireInternal, (req, res) => {
  const { uuid, ign, amount, itemId, itemName } = req.body;
  if (!uuid || !amount) return res.status(400).json({ error: 'Missing fields' });

  const result = debit(
    uuid.replace(/-/g,'').toLowerCase(),
    ign || uuid,
    amount,
    'spend',
    `Purchased: ${itemName || itemId}`
  );
  res.json(result);
});

// GET /history/:uuid — transaction history for a player
app.get('/history/:uuid', requireInternal, (req, res) => {
  const uuid = req.params.uuid.replace(/-/g,'').toLowerCase();
  const rows = db.prepare(
    'SELECT type,amount,ref,granted_by,ts FROM transactions WHERE uuid=? ORDER BY ts DESC LIMIT 50'
  ).all(uuid);
  res.json({ uuid, transactions: rows });
});

// GET /leaderboard — top H-Buck balances (for owner panel)
app.get('/leaderboard', requireInternal, (req, res) => {
  const rows = db.prepare(
    'SELECT ign, balance FROM balances ORDER BY balance DESC LIMIT 25'
  ).all();
  res.json({ leaderboard: rows });
});

// ── Stripe Webhook ────────────────────────────────────────────────────────────
async function handleStripeWebhook(req, res) {
  const sig = req.headers['stripe-signature'];
  let event;
  try {
    event = stripe.webhooks.constructEvent(req.body, sig, process.env.STRIPE_WEBHOOK_SECRET);
  } catch (e) {
    console.error('[HBucks] Webhook signature failure:', e.message);
    return res.status(400).send('Webhook Error: ' + e.message);
  }

  if (event.type === 'checkout.session.completed') {
    const session = event.data.object;
    const pending = db.prepare('SELECT * FROM pending_checkouts WHERE session_id=?').get(session.id);

    if (pending && session.payment_status === 'paid') {
      const uuid  = pending.uuid.replace(/-/g,'').toLowerCase();
      const bucks = pending.bucks;

      credit(uuid, pending.ign, bucks, 'purchase', session.id, null);
      db.prepare('DELETE FROM pending_checkouts WHERE session_id=?').run(session.id);

      console.log(`[HBucks] ✓ Payment: ${pending.ign} +${bucks} H-Bucks (session ${session.id})`);
    }
  }

  res.json({ received: true });
}

// ── Start ─────────────────────────────────────────────────────────────────────
app.listen(PORT, () => {
  console.log(`[HBucks] Backend running on port ${PORT}`);
  console.log(`[HBucks] ${PACKAGES.length} packages configured`);
  console.log(`[HBucks] ${ownerUuids.length} owners, ${adminUuids.length} admins authorized`);
});
