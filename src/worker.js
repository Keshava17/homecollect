// HomeCollect API — Cloudflare Worker + D1
const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS staff (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, role TEXT NOT NULL, phone TEXT DEFAULT '', pin_hash TEXT NOT NULL, salt TEXT NOT NULL, active INTEGER DEFAULT 1, fails INTEGER DEFAULT 0, locked_until INTEGER DEFAULT 0, created_at INTEGER)`,
  `CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, staff_id INTEGER NOT NULL, expires INTEGER NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS bookings (id INTEGER PRIMARY KEY AUTOINCREMENT, date TEXT NOT NULL, slot TEXT NOT NULL, name TEXT NOT NULL, age TEXT DEFAULT '', sex TEXT DEFAULT '', phone TEXT DEFAULT '', address TEXT DEFAULT '', map_url TEXT DEFAULT '', tests TEXT DEFAULT '[]', fasting INTEGER DEFAULT 0, staff_id INTEGER, status TEXT DEFAULT 'booked', amount REAL DEFAULT 0, pay_mode TEXT DEFAULT '', paid INTEGER DEFAULT 0, notes TEXT DEFAULT '', created_by INTEGER, created_at INTEGER, updated_at INTEGER, onway_at INTEGER, collected_at INTEGER, reached_at INTEGER)`,
  `CREATE INDEX IF NOT EXISTS idx_b_date ON bookings(date)`,
  `CREATE INDEX IF NOT EXISTS idx_b_staff ON bookings(staff_id, date)`,
];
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

function bookingFields(body) {
  const tests = Array.isArray(body.tests) ? body.tests.map((t) => str(t, 60)).filter(Boolean).slice(0, 30) : [];
  const date = str(body.date, 10);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) throw new Error('Pick a date');
  const slot = str(body.slot, 5);
  if (!/^\d{2}:\d{2}$/.test(slot)) throw new Error('Pick a time slot');
  const name = str(body.name, 80);
  if (!name) throw new Error('Enter the patient name');
  const amount = Number(body.amount) || 0;
  return {
    date, slot, name,
    age: str(body.age, 10), sex: ['M', 'F', 'O', ''].includes(body.sex) ? body.sex : '',
    phone: str(body.phone, 15).replace(/[^\d+]/g, ''), address: str(body.address, 300), map_url: str(body.map_url, 500),
    tests: JSON.stringify(tests), fasting: body.fasting ? 1 : 0,
    amount: Math.max(0, Math.round(amount * 100) / 100), pay_mode: ['cash', 'upi', 'card', ''].includes(body.pay_mode) ? body.pay_mode : '',
    paid: body.paid ? 1 : 0, notes: str(body.notes, 300),
  };
}

async function api(req, env, url) {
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
    const r = await db.prepare(`INSERT INTO bookings (date, slot, name, age, sex, phone, address, map_url, tests, fasting, amount, pay_mode, paid, notes, staff_id, status, created_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
      .bind(f.date, f.slot, f.name, f.age, f.sex, f.phone, f.address, f.map_url, f.tests, f.fasting, f.amount, f.pay_mode, f.paid, f.notes, staffId, staffId ? 'assigned' : 'booked', me.id, t, t).run();
    return json({ ok: true, id: r.meta.last_row_id });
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
      if (body.paid !== undefined) { q += ', paid = ?'; args.push(body.paid ? 1 : 0); }
      if (body.pay_mode !== undefined && ['cash', 'upi', 'card', ''].includes(body.pay_mode)) { q += ', pay_mode = ?'; args.push(body.pay_mode); }
      q += ' WHERE id = ?'; args.push(id);
      await db.prepare(q).bind(...args).run();
      return json({ ok: true });
    }
    if (!mm[2] && m === 'PUT') {
      if (!isDesk) return err('Not allowed', 403);
      let f; try { f = bookingFields({ ...cleanBooking(b), ...body }); } catch (e) { return err(e.message); }
      const staffId = body.staff_id === undefined ? b.staff_id : (Number(body.staff_id) || null);
      let status = b.status;
      if (status === 'booked' && staffId) status = 'assigned';
      if (status === 'assigned' && !staffId) status = 'booked';
      await db.prepare(`UPDATE bookings SET date=?, slot=?, name=?, age=?, sex=?, phone=?, address=?, map_url=?, tests=?, fasting=?, amount=?, pay_mode=?, paid=?, notes=?, staff_id=?, status=?, updated_at=? WHERE id=?`)
        .bind(f.date, f.slot, f.name, f.age, f.sex, f.phone, f.address, f.map_url, f.tests, f.fasting, f.amount, f.pay_mode, f.paid, f.notes, staffId, status, now(), id).run();
      return json({ ok: true });
    }
    if (!mm[2] && m === 'DELETE') {
      if (!isAdmin) return err('Only admin can delete', 403);
      await db.prepare('DELETE FROM bookings WHERE id = ?').bind(id).run();
      return json({ ok: true });
    }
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
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname.startsWith('/api/')) {
      try { return await api(req, env, url); } catch (e) { return err('Server error: ' + e.message, 500); }
    }
    return env.ASSETS.fetch(req);
  },
};
