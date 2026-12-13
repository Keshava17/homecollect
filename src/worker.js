// HomeCollect API — Cloudflare Worker + D1
import { getVapid, sendPush } from './push.js';
const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS staff (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, role TEXT NOT NULL, phone TEXT DEFAULT '', pin_hash TEXT NOT NULL, salt TEXT NOT NULL, active INTEGER DEFAULT 1, fails INTEGER DEFAULT 0, locked_until INTEGER DEFAULT 0, created_at INTEGER)`,
  `CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, staff_id INTEGER NOT NULL, expires INTEGER NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS bookings (id INTEGER PRIMARY KEY AUTOINCREMENT, date TEXT NOT NULL, slot TEXT NOT NULL, name TEXT NOT NULL, age TEXT DEFAULT '', sex TEXT DEFAULT '', phone TEXT DEFAULT '', address TEXT DEFAULT '', map_url TEXT DEFAULT '', tests TEXT DEFAULT '[]', fasting INTEGER DEFAULT 0, staff_id INTEGER, status TEXT DEFAULT 'booked', amount REAL DEFAULT 0, pay_mode TEXT DEFAULT '', paid INTEGER DEFAULT 0, notes TEXT DEFAULT '', created_by INTEGER, created_at INTEGER, updated_at INTEGER, onway_at INTEGER, collected_at INTEGER, reached_at INTEGER)`,
  `CREATE INDEX IF NOT EXISTS idx_b_date ON bookings(date)`,
  `CREATE INDEX IF NOT EXISTS idx_b_staff ON bookings(staff_id, date)`,
  `CREATE TABLE IF NOT EXISTS config (key TEXT PRIMARY KEY, value TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS push_subs (id INTEGER PRIMARY KEY AUTOINCREMENT, staff_id INTEGER NOT NULL, endpoint TEXT NOT NULL UNIQUE, p256dh TEXT NOT NULL, auth TEXT NOT NULL, created_at INTEGER)`,
  `CREATE TABLE IF NOT EXISTS track (id INTEGER PRIMARY KEY AUTOINCREMENT, booking_id INTEGER NOT NULL, lat REAL NOT NULL, lng REAL NOT NULL, at INTEGER NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS idx_track ON track(booking_id, at)`,
];
const NEW_COLS = { lat: 'REAL', lng: 'REAL', cur_lat: 'REAL', cur_lng: 'REAL', cur_at: 'INTEGER', assigned_at: 'INTEGER' };
const PUSH_SUBJECT = 'https://homecollect.keshavayadav99.workers.dev';
const LABEL = { booked: 'Booked', assigned: 'Assigned', onway: 'On the way', collected: 'Sample collected', reached: 'Reached lab', cancelled: 'Cancelled' };
const ROLES = ['admin', 'frontdesk', 'phlebo'];
const STATUSES = ['booked', 'assigned', 'onway', 'collected', 'reached', 'cancelled'];
const SESSION_DAYS = 30;
let schemaReady = false;

const json = (data, status = 200) => new Response(JSON.stringify(data), {
  status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
});
const err = (msg, status = 400) => json({ error: msg }, status);
const now = () => Date.now();
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
const rand = (n) => hex(crypto.getRandomValues(new Uint8Array(n)));

async function hashPin(pin, salt) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(pin), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: new TextEncoder().encode(salt), iterations: 100000 }, key, 256);
  return hex(bits);
}
const validPin = (p) => typeof p === 'string' && /^\d{4}$/.test(p);
const str = (v, max = 300) => (v == null ? '' : String(v).trim().slice(0, max));

async function ensureSchema(db) {
  if (schemaReady) return;
  await db.batch(SCHEMA.map((s) => db.prepare(s)));
  const cols = (await db.prepare('PRAGMA table_info(bookings)').all()).results.map((c) => c.name);
  const missing = Object.entries(NEW_COLS).filter(([c]) => !cols.includes(c));
  if (missing.length) await db.batch(missing.map(([c, t]) => db.prepare(`ALTER TABLE bookings ADD COLUMN ${c} ${t}`)));
  schemaReady = true;
}

async function auth(req, db) {
  const h = req.headers.get('authorization') || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : '';
  if (!token) return null;
  const row = await db.prepare(`SELECT s.id, s.name, s.role, s.phone, s.active, x.expires FROM sessions x JOIN staff s ON s.id = x.staff_id WHERE x.token = ?`).bind(token).first();
  if (!row || row.expires < now() || !row.active) return null;
  return row;
}

function cleanBooking(b) {
  return { ...b, tests: (() => { try { return JSON.parse(b.tests || '[]'); } catch { return []; } })(), fasting: !!b.fasting, paid: !!b.paid };
}

const validLL = (lat, lng) => Number.isFinite(lat) && Number.isFinite(lng) && Math.abs(lat) <= 90 && Math.abs(lng) <= 180 && !(lat === 0 && lng === 0);
const slot12 = (t) => { let [h, m] = String(t).split(':').map(Number); const ap = h >= 12 ? 'pm' : 'am'; h = h % 12 || 12; return `${h}:${String(m).padStart(2, '0')} ${ap}`; };

// Send a push to staff matched by role list and/or staff ids, skipping `except`.
function notify(env, ctx, { roles = [], ids = [], except = 0 }, data) {
  const job = (async () => {
    const db = env.DB;
    const conds = [];
    const args = [];
    if (roles.length) { conds.push(`s.role IN (${roles.map(() => '?').join(',')})`); args.push(...roles); }
    if (ids.length) { conds.push(`s.id IN (${ids.map(() => '?').join(',')})`); args.push(...ids); }
    if (!conds.length) return;
    const subs = (await db.prepare(`SELECT p.* FROM push_subs p JOIN staff s ON s.id = p.staff_id WHERE s.active = 1 AND p.staff_id != ? AND (${conds.join(' OR ')})`).bind(except, ...args).all()).results;
    if (!subs.length) return;
    const vapid = await getVapid(db);
    await Promise.all(subs.map(async (sub) => {
      try {
        const st = await sendPush(vapid, sub, data, PUSH_SUBJECT);
        if (st === 404 || st === 410) await db.prepare('DELETE FROM push_subs WHERE id = ?').bind(sub.id).run();
      } catch (e) { /* ignore one failed device */ }
    }));
  })();
  if (ctx && ctx.waitUntil) ctx.waitUntil(job); else return job;
}

function notifyAssigned(env, ctx, staffId, id, f, except) {
  const d = new Date(f.date + 'T12:00:00Z').toLocaleDateString('en-IN', { weekday: 'short', day: 'numeric', month: 'short', timeZone: 'UTC' });
  notify(env, ctx, { ids: [staffId], except }, { title: 'New visit for you', body: `${f.name}, ${d} ${slot12(f.slot)}${f.address ? ', ' + f.address : ''}${f.fasting ? '. Fasting.' : ''}`, url: `/?date=${f.date}`, tag: 'visit-' + id });
}

function bookingFields(body) {
  const tests = Array.isArray(body.tests) ? body.tests.map((t) => str(t, 60)).filter(Boolean).slice(0, 30) : [];
  const date = str(body.date, 10);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) throw new Error('Pick a date');
  const slot = str(body.slot, 5);
  if (!/^\d{2}:\d{2}$/.test(slot)) throw new Error('Pick a time slot');
  const name = str(body.name, 80);
  if (!name) throw new Error('Enter the patient name');
  const amount = Number(body.amount) || 0;
  const lat = Number(body.lat), lng = Number(body.lng);
  const hasPin = body.lat != null && body.lat !== '' && Number.isFinite(lat) && Number.isFinite(lng) && Math.abs(lat) <= 90 && Math.abs(lng) <= 180;
  return {
    lat: hasPin ? lat : null, lng: hasPin ? lng : null,
    date, slot, name,
    age: str(body.age, 10), sex: ['M', 'F', 'O', ''].includes(body.sex) ? body.sex : '',
    phone: str(body.phone, 15).replace(/[^\d+]/g, ''), address: str(body.address, 300), map_url: str(body.map_url, 500),
    tests: JSON.stringify(tests), fasting: body.fasting ? 1 : 0,
    amount: Math.max(0, Math.round(amount * 100) / 100), pay_mode: ['cash', 'upi', 'card', ''].includes(body.pay_mode) ? body.pay_mode : '',
    paid: body.paid ? 1 : 0, notes: str(body.notes, 300),
  };
}

async function api(req, env, url, ctx) {
  const db = env.DB;
  await ensureSchema(db);
  const p = url.pathname.replace(/^\/api/, '');
  const m = req.method;
  const body = m === 'POST' || m === 'PUT' ? await req.json().catch(() => ({})) : {};

  // ---------- public ----------
  if (p === '/status' && m === 'GET') {
    const c = await db.prepare('SELECT COUNT(*) n FROM staff').first();
    return json({ setup: c.n === 0 });
  }
  if (p === '/setup' && m === 'POST') {
    const c = await db.prepare('SELECT COUNT(*) n FROM staff').first();
    if (c.n > 0) return err('Setup already done', 403);
    const name = str(body.name, 40);
    if (!name) return err('Enter your name');
    if (!validPin(body.pin)) return err('PIN must be 4 digits');
    const salt = rand(16);
    await db.prepare("INSERT INTO staff (name, role, phone, pin_hash, salt, created_at) VALUES (?, 'admin', ?, ?, ?, ?)")
      .bind(name, str(body.phone, 15), await hashPin(body.pin, salt), salt, now()).run();
    return json({ ok: true });
  }
  if (p === '/staff-names' && m === 'GET') {
    const r = await db.prepare('SELECT id, name, role FROM staff WHERE active = 1 ORDER BY name').all();
    return json(r.results);
  }
  if (p === '/login' && m === 'POST') {
    const s = await db.prepare('SELECT * FROM staff WHERE id = ? AND active = 1').bind(Number(body.staff_id) || 0).first();
    if (!s) return err('Pick your name', 400);
    if (s.locked_until > now()) return err(`Too many wrong PINs. Try again in ${Math.ceil((s.locked_until - now()) / 60000)} min`, 429);
    if (!validPin(body.pin) || (await hashPin(body.pin, s.salt)) !== s.pin_hash) {
      const fails = s.fails + 1;
      const lock = fails >= 5 ? now() + 5 * 60000 : 0;
      await db.prepare('UPDATE staff SET fails = ?, locked_until = ? WHERE id = ?').bind(lock ? 0 : fails, lock, s.id).run();
      return err(lock ? 'Too many wrong PINs. Locked for 5 min' : `Wrong PIN (${5 - fails} tries left)`, 401);
    }
    const token = rand(32);
    await db.batch([
      db.prepare('UPDATE staff SET fails = 0, locked_until = 0 WHERE id = ?').bind(s.id),
      db.prepare('DELETE FROM sessions WHERE expires < ?').bind(now()),
      db.prepare('INSERT INTO sessions (token, staff_id, expires) VALUES (?, ?, ?)').bind(token, s.id, now() + SESSION_DAYS * 864e5),
    ]);
    return json({ token, me: { id: s.id, name: s.name, role: s.role, phone: s.phone } });
  }

  // ---------- signed in ----------
  const me = await auth(req, db);
  if (!me) return err('Please log in again', 401);
  const isAdmin = me.role === 'admin';
  const isDesk = me.role === 'admin' || me.role === 'frontdesk';

  if (p === '/me' && m === 'GET') return json({ id: me.id, name: me.name, role: me.role, phone: me.phone });
  if (p === '/logout' && m === 'POST') {
    const token = req.headers.get('authorization').slice(7);
    await db.prepare('DELETE FROM sessions WHERE token = ?').bind(token).run();
    return json({ ok: true });
  }
  if (p === '/staff' && m === 'GET') {
    if (!isDesk) return err('Not allowed', 403);
    const r = await db.prepare(`SELECT id, name, role, phone, active FROM staff ${isAdmin ? '' : 'WHERE active = 1'} ORDER BY active DESC, name`).all();
    return json(r.results);
  }
  if (p === '/staff' && m === 'POST') {
    if (!isAdmin) return err('Only admin can add staff', 403);
    const name = str(body.name, 40);
    if (!name) return err('Enter a name');
    if (!ROLES.includes(body.role)) return err('Pick a role');
    if (!validPin(body.pin)) return err('PIN must be 4 digits');
    const salt = rand(16);
    const r = await db.prepare('INSERT INTO staff (name, role, phone, pin_hash, salt, created_at) VALUES (?, ?, ?, ?, ?, ?)')
      .bind(name, body.role, str(body.phone, 15).replace(/[^\d+]/g, ''), await hashPin(body.pin, salt), salt, now()).run();
    return json({ ok: true, id: r.meta.last_row_id });
  }
  let mm = p.match(/^\/staff\/(\d+)$/);
  if (mm && m === 'PUT') {
    if (!isAdmin) return err('Only admin can change staff', 403);
    const id = Number(mm[1]);
    const s = await db.prepare('SELECT * FROM staff WHERE id = ?').bind(id).first();
    if (!s) return err('Not found', 404);
    const role = ROLES.includes(body.role) ? body.role : s.role;
    const active = body.active === undefined ? s.active : (body.active ? 1 : 0);
    if (id === me.id && (role !== 'admin' || !active)) return err("You can't remove your own admin access");
    const stmts = [db.prepare('UPDATE staff SET name = ?, role = ?, phone = ?, active = ? WHERE id = ?')
      .bind(str(body.name, 40) || s.name, role, body.phone === undefined ? s.phone : str(body.phone, 15).replace(/[^\d+]/g, ''), active, id)];
    if (body.pin !== undefined) {
      if (!validPin(body.pin)) return err('PIN must be 4 digits');
      const salt = rand(16);
      stmts.push(db.prepare('UPDATE staff SET pin_hash = ?, salt = ?, fails = 0, locked_until = 0 WHERE id = ?').bind(await hashPin(body.pin, salt), salt, id));
      stmts.push(db.prepare('DELETE FROM sessions WHERE staff_id = ? AND staff_id != ?').bind(id, me.id));
    }
    if (!active) stmts.push(db.prepare('DELETE FROM sessions WHERE staff_id = ?').bind(id));
    await db.batch(stmts);
    return json({ ok: true });
  }

  if (p === '/bookings' && m === 'GET') {
    const from = str(url.searchParams.get('from'), 10);
    const to = str(url.searchParams.get('to'), 10) || from;
    if (!/^\d{4}-\d{2}-\d{2}$/.test(from) || !/^\d{4}-\d{2}-\d{2}$/.test(to)) return err('Bad date');
    let q = 'SELECT b.*, s.name staff_name, s.phone staff_phone FROM bookings b LEFT JOIN staff s ON s.id = b.staff_id WHERE b.date BETWEEN ? AND ?';
    const args = [from, to];
    if (me.role === 'phlebo') { q += ' AND b.staff_id = ?'; args.push(me.id); }
    q += ' ORDER BY b.date, b.slot, b.id';
    const r = await db.prepare(q).bind(...args).all();
    return json(r.results.map(cleanBooking));
  }
  if (p === '/bookings' && m === 'POST') {
    if (!isDesk) return err('Not allowed', 403);
    let f; try { f = bookingFields(body); } catch (e) { return err(e.message); }
    const staffId = Number(body.staff_id) || null;
    const t = now();
    const r = await db.prepare(`INSERT INTO bookings (date, slot, name, age, sex, phone, address, map_url, tests, fasting, amount, pay_mode, paid, notes, staff_id, status, created_by, created_at, updated_at, lat, lng, assigned_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
      .bind(f.date, f.slot, f.name, f.age, f.sex, f.phone, f.address, f.map_url, f.tests, f.fasting, f.amount, f.pay_mode, f.paid, f.notes, staffId, staffId ? 'assigned' : 'booked', me.id, t, t, f.lat, f.lng, staffId ? t : null).run();
    const id = r.meta.last_row_id;
    if (staffId) notifyAssigned(env, ctx, staffId, id, f, me.id);
    return json({ ok: true, id });
  }
  mm = p.match(/^\/bookings\/(\d+)(\/status)?$/);
  if (mm) {
    const id = Number(mm[1]);
    const b = await db.prepare('SELECT * FROM bookings WHERE id = ?').bind(id).first();
    if (!b) return err('Booking not found', 404);
    if (me.role === 'phlebo' && b.staff_id !== me.id) return err('Not your visit', 403);

    if (mm[2] && m === 'POST') {
      const st = body.status;
      if (!STATUSES.includes(st)) return err('Bad status');
      if (me.role === 'phlebo' && !['onway', 'collected', 'reached', 'assigned'].includes(st)) return err('Not allowed', 403);
      const t = now();
      const col = { onway: 'onway_at', collected: 'collected_at', reached: 'reached_at' }[st];
      let q = 'UPDATE bookings SET status = ?, updated_at = ?';
      const args = [st, t];
      if (col) { q += `, ${col} = ?`; args.push(t); }
      const lat = Number(body.lat), lng = Number(body.lng);
      const pt = body.lat != null && validLL(lat, lng);
      if (st === 'onway') {
        await db.prepare('DELETE FROM track WHERE booking_id = ?').bind(id).run();
        if (pt) { q += ', cur_lat = ?, cur_lng = ?, cur_at = ?'; args.push(lat, lng, t); await db.prepare('INSERT INTO track (booking_id, lat, lng, at) VALUES (?,?,?,?)').bind(id, lat, lng, t).run(); }
      }
      if (st === 'collected' && pt && b.lat == null) { q += ', lat = ?, lng = ?'; args.push(lat, lng); }
      if (body.paid !== undefined) { q += ', paid = ?'; args.push(body.paid ? 1 : 0); }
      if (body.pay_mode !== undefined && ['cash', 'upi', 'card', ''].includes(body.pay_mode)) { q += ', pay_mode = ?'; args.push(body.pay_mode); }
      q += ' WHERE id = ?'; args.push(id);
      await db.prepare(q).bind(...args).run();
      if (st !== b.status) {
        const who = (await db.prepare('SELECT name FROM staff WHERE id = ?').bind(b.staff_id || 0).first())?.name || me.name;
        const paidNow = body.paid ? ` ₹${b.amount} ${(body.pay_mode || b.pay_mode || '').toUpperCase()} received.` : '';
        const text = { onway: `${who} is going to ${b.name}${b.address ? ', ' + b.address : ''}. Tap to track live.`, collected: `${who} collected ${b.name}'s sample.${paidNow}`, reached: `${b.name}'s sample reached the lab.`, cancelled: `${b.name}'s visit was cancelled by ${me.name}.`, assigned: `${b.name}'s visit is back to assigned.`, booked: `${b.name}'s visit was restored.` }[st];
        notify(env, ctx, { roles: ['admin', 'frontdesk'], except: me.id }, { title: LABEL[st], body: text, url: st === 'onway' ? `/?track=${id}` : `/?date=${b.date}`, tag: 'b-' + id });
      }
      return json({ ok: true });
    }
    if (!mm[2] && m === 'PUT') {
      if (!isDesk) return err('Not allowed', 403);
      let f; try { f = bookingFields({ ...cleanBooking(b), ...body }); } catch (e) { return err(e.message); }
      const staffId = body.staff_id === undefined ? b.staff_id : (Number(body.staff_id) || null);
      let status = b.status;
      if (status === 'booked' && staffId) status = 'assigned';
      if (status === 'assigned' && !staffId) status = 'booked';
      const changedStaff = staffId && staffId !== b.staff_id;
      await db.prepare(`UPDATE bookings SET date=?, slot=?, name=?, age=?, sex=?, phone=?, address=?, map_url=?, tests=?, fasting=?, amount=?, pay_mode=?, paid=?, notes=?, staff_id=?, status=?, updated_at=?, lat=?, lng=?, assigned_at=? WHERE id=?`)
        .bind(f.date, f.slot, f.name, f.age, f.sex, f.phone, f.address, f.map_url, f.tests, f.fasting, f.amount, f.pay_mode, f.paid, f.notes, staffId, status, now(), f.lat, f.lng, changedStaff ? now() : (staffId ? b.assigned_at : null), id).run();
      if (changedStaff) notifyAssigned(env, ctx, staffId, id, f, me.id);
      return json({ ok: true });
    }
    if (!mm[2] && m === 'DELETE') {
      if (!isAdmin) return err('Only admin can delete', 403);
      await db.prepare('DELETE FROM bookings WHERE id = ?').bind(id).run();
      return json({ ok: true });
    }
  }

  mm = p.match(/^\/bookings\/(\d+)\/(location|track)$/);
  if (mm) {
    const id = Number(mm[1]);
    const b = await db.prepare('SELECT b.*, s.name staff_name, s.phone staff_phone, c.name created_by_name FROM bookings b LEFT JOIN staff s ON s.id = b.staff_id LEFT JOIN staff c ON c.id = b.created_by WHERE b.id = ?').bind(id).first();
    if (!b) return err('Booking not found', 404);
    if (mm[2] === 'location' && m === 'POST') {
      if (b.staff_id !== me.id) return err('Not your visit', 403);
      if (b.status !== 'onway') return json({ ok: false, stop: true });
      const lat = Number(body.lat), lng = Number(body.lng);
      if (!validLL(lat, lng)) return err('Bad location');
      const t = now();
      await db.batch([
        db.prepare('UPDATE bookings SET cur_lat = ?, cur_lng = ?, cur_at = ? WHERE id = ?').bind(lat, lng, t, id),
        db.prepare('INSERT INTO track (booking_id, lat, lng, at) VALUES (?,?,?,?)').bind(id, lat, lng, t),
      ]);
      return json({ ok: true });
    }
    if (mm[2] === 'track' && m === 'GET') {
      if (me.role === 'phlebo' && b.staff_id !== me.id) return err('Not your visit', 403);
      const pts = (await db.prepare('SELECT lat, lng, at FROM track WHERE booking_id = ? ORDER BY at').bind(id).all()).results;
      const step = Math.max(1, Math.ceil(pts.length / 400));
      const path = pts.filter((_, i) => i % step === 0 || i === pts.length - 1);
      return json({ booking: cleanBooking(b), path });
    }
  }

  if (p === '/push/key' && m === 'GET') return json({ key: (await getVapid(db)).pub });
  if (p === '/push/subscribe' && m === 'POST') {
    const ep = str(body.endpoint, 1000), k = body.keys || {};
    if (!/^https:\/\//.test(ep) || !k.p256dh || !k.auth) return err('Bad subscription');
    await db.prepare('INSERT INTO push_subs (staff_id, endpoint, p256dh, auth, created_at) VALUES (?,?,?,?,?) ON CONFLICT(endpoint) DO UPDATE SET staff_id = excluded.staff_id, p256dh = excluded.p256dh, auth = excluded.auth')
      .bind(me.id, ep, str(k.p256dh, 200), str(k.auth, 100), now()).run();
    return json({ ok: true });
  }
  if (p === '/push/unsubscribe' && m === 'POST') {
    await db.prepare('DELETE FROM push_subs WHERE endpoint = ? AND staff_id = ?').bind(str(body.endpoint, 1000), me.id).run();
    return json({ ok: true });
  }
  if (p === '/push/test' && m === 'POST') {
    await notify(env, null, { ids: [me.id], except: -1 }, { title: 'HomeCollect', body: 'Notifications are on for this phone.', url: '/' });
    return json({ ok: true });
  }

  if (p === '/reports' && m === 'GET') {
    if (!isDesk) return err('Not allowed', 403);
    const from = str(url.searchParams.get('from'), 10), to = str(url.searchParams.get('to'), 10);
    if (!/^\d{4}-\d{2}-\d{2}$/.test(from) || !/^\d{4}-\d{2}-\d{2}$/.test(to)) return err('Bad date');
    const [byStatus, byStaff, byPay, tat] = await db.batch([
      db.prepare('SELECT status, COUNT(*) n FROM bookings WHERE date BETWEEN ? AND ? GROUP BY status').bind(from, to),
      db.prepare(`SELECT COALESCE(s.name, 'Not assigned') name, COUNT(*) n, SUM(CASE WHEN b.status IN ('collected','reached') THEN 1 ELSE 0 END) done FROM bookings b LEFT JOIN staff s ON s.id = b.staff_id WHERE b.date BETWEEN ? AND ? AND b.status != 'cancelled' GROUP BY b.staff_id ORDER BY n DESC`).bind(from, to),
      db.prepare(`SELECT COALESCE(NULLIF(pay_mode,''),'not set') mode, SUM(amount) total, COUNT(*) n FROM bookings WHERE date BETWEEN ? AND ? AND paid = 1 AND status != 'cancelled' GROUP BY mode`).bind(from, to),
      db.prepare(`SELECT AVG((reached_at - collected_at) / 60000.0) avg_min FROM bookings WHERE date BETWEEN ? AND ? AND reached_at IS NOT NULL AND collected_at IS NOT NULL`).bind(from, to),
    ]);
    return json({ byStatus: byStatus.results, byStaff: byStaff.results, byPay: byPay.results, avgTransitMin: tat.results[0]?.avg_min ?? null });
  }
  return err('Not found', 404);
}

export default {
  async fetch(req, env, ctx) {
    const url = new URL(req.url);
    if (url.pathname.startsWith('/api/')) {
      try { return await api(req, env, url, ctx); } catch (e) { return err('Server error: ' + e.message, 500); }
    }
    return env.ASSETS.fetch(req);
  },
};
