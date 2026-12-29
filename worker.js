/**
 * STUD4YOU Cloudflare Worker Backend (D1 + R2)
 * Drop-in REST API replacement for app.py
 */

const ALLOWED_IMAGES = new Set(['png', 'jpg', 'jpeg', 'gif', 'webp']);
const ALLOWED_PDFS = new Set(['pdf']);
const MAX_UPLOAD_BYTES = 16 * 1024 * 1024; // 16 MB

// ─── HELPERS: CORS, JSON, CRYPTO & AUTH ───────────────────────────────────────

function corsHeaders(env, origin = null) {
  const allowed = env.CORS_ORIGIN === '*' ? (origin || '*') : env.CORS_ORIGIN;
  return {
    'Access-Control-Allow-Origin': allowed,
    'Access-Control-Allow-Methods': 'GET, POST, PUT, PATCH, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Access-Control-Allow-Credentials': 'true',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'SAMEORIGIN',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
  };
}

function jsonResponse(data, status = 200, env = {}, origin = null, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json',
      ...corsHeaders(env, origin),
      ...extraHeaders,
    },
  });
}

function toBase64Url(buffer) {
  const bytes = new Uint8Array(buffer);
  let str = '';
  for (const b of bytes) str += String.fromCharCode(b);
  return btoa(str).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromBase64Url(str) {
  str = str.replace(/-/g, '+').replace(/_/g, '/');
  while (str.length % 4) str += '=';
  const binary = atob(str);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

async function hashPassword(password) {
  const enc = new TextEncoder();
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' },
    key,
    256
  );
  return `pbkdf2$${toBase64Url(salt)}$${toBase64Url(bits)}`;
}

async function verifyPassword(password, storedHash) {
  if (!storedHash || !storedHash.startsWith('pbkdf2$')) return false;
  const [, saltB64, hashB64] = storedHash.split('$');
  const enc = new TextEncoder();
  const salt = fromBase64Url(saltB64);
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' },
    key,
    256
  );
  return toBase64Url(bits) === hashB64;
}

async function signToken(payload, secret) {
  const enc = new TextEncoder();
  const header = toBase64Url(enc.encode(JSON.stringify({ alg: 'HS256', typ: 'JWT' })));
  const body = toBase64Url(enc.encode(JSON.stringify({ ...payload, exp: Date.now() + 7 * 24 * 60 * 60 * 1000 })));
  const data = `${header}.${body}`;
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(data));
  return `${data}.${toBase64Url(sig)}`;
}

async function verifyToken(token, secret) {
  if (!token) return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [header, body, sig] = parts;
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
  const ok = await crypto.subtle.verify('HMAC', key, fromBase64Url(sig), enc.encode(`${header}.${body}`));
  if (!ok) return null;
  const payload = JSON.parse(new TextDecoder().decode(fromBase64Url(body)));
  if (payload.exp < Date.now()) return null;
  return payload;
}

async function getSession(request, env) {
  const auth = request.headers.get('Authorization');
  let token = auth?.startsWith('Bearer ') ? auth.slice(7) : null;
  if (!token) {
    const cookie = request.headers.get('Cookie') || '';
    const match = cookie.match(/stud4you_token=([^;]+)/);
    if (match) token = match[1];
  }
  if (!token) return null;
  return verifyToken(token, env.STUD4YOU_SECRET_KEY || 'stud4you_secure_portal_key_2026_v2');
}

// ─── HELPERS: FILE VALIDATION & R2 UPLOAD ─────────────────────────────────────

function sanitizeFilename(name) {
  return name.replace(/[^a-zA-Z0-9._-]/g, '_');
}

async function saveValidatedUpload(file, allowedExts, env) {
  if (!file || !(file instanceof File) || !file.name) return { key: null, error: null };
  if (file.size > MAX_UPLOAD_BYTES) return { key: null, error: 'File exceeds 16 MB limit.' };

  const cleanName = sanitizeFilename(file.name);
  const parts = cleanName.split('.');
  if (parts.length < 2) return { key: null, error: 'File must have a valid extension.' };
  const ext = parts.pop().toLowerCase();
  if (!allowedExts.has(ext)) {
    return { key: null, error: `Unsupported file type '.${ext}'. Allowed: ${[...allowedExts].join(', ')}.` };
  }

  const buffer = await file.arrayBuffer();
  const h = new Uint8Array(buffer.slice(0, 12));
  const startsWith = (...bytes) => bytes.every((b, i) => h[i] === b);

  if (ext === 'pdf' && !startsWith(0x25, 0x50, 0x44, 0x46, 0x2d)) return { key: null, error: 'Invalid PDF header.' };
  if ((ext === 'jpg' || ext === 'jpeg') && !startsWith(0xff, 0xd8, 0xff)) return { key: null, error: 'Invalid JPEG image.' };
  if (ext === 'png' && !startsWith(0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a)) return { key: null, error: 'Invalid PNG image.' };
  if (ext === 'gif' && !(startsWith(0x47, 0x49, 0x46, 0x38, 0x37, 0x61) || startsWith(0x47, 0x49, 0x46, 0x38, 0x39, 0x61))) {
    return { key: null, error: 'Invalid GIF image.' };
  }
  if (ext === 'webp') {
    const headerStr = new TextDecoder().decode(h);
    if (!headerStr.startsWith('RIFF') || !headerStr.includes('WEBP')) return { key: null, error: 'Invalid WEBP image.' };
  }

  const storedKey = `${crypto.randomUUID().replace(/-/g, '')}_${cleanName}`;
  await env.UPLOADS.put(storedKey, buffer, {
    httpMetadata: { contentType: file.type || (ext === 'pdf' ? 'application/pdf' : `image/${ext}`) },
  });
  return { key: storedKey, error: null };
}

// ─── HELPERS: DB LOGGING & NOTIFICATIONS ──────────────────────────────────────

async function logActivity(env, userId, action, request) {
  try {
    const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
    await env.DB.prepare('INSERT INTO activities (user_id, action, ip_address) VALUES (?, ?, ?)')
      .bind(userId, action, ip)
      .run();
  } catch (_) {}
}

async function createNotification(env, userId, actorId, verb, targetId = null) {
  if (userId === actorId) return;
  try {
    await env.DB.prepare('INSERT INTO notifications (user_id, actor_id, verb, target_id) VALUES (?, ?, ?, ?)')
      .bind(userId, actorId, verb, targetId)
      .run();
  } catch (_) {}
}

// ─── MAIN FETCH HANDLER ───────────────────────────────────────────────────────

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';
    const method = request.method;
    const origin = request.headers.get('Origin');

    if (method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders(env, origin) });
    }

    try {
      // ── 1. SERVE R2 UPLOADS: GET /api/uploads/:key ──────────────────────────
      if (path.startsWith('/api/uploads/') && method === 'GET') {
        const key = decodeURIComponent(path.replace('/api/uploads/', ''));
        const obj = await env.UPLOADS.get(key);
        if (!obj) return new Response('File not found', { status: 404, headers: corsHeaders(env, origin) });
        const headers = new Headers(corsHeaders(env, origin));
        obj.writeHttpMetadata(headers);
        headers.set('etag', obj.httpEtag);
        return new Response(obj.body, { headers });
      }

      // ── 2. AUTH: REGISTER, LOGIN, LOGOUT, ME ────────────────────────────────
      if (path === '/api/auth/register' && method === 'POST') {
        const form = await request.formData();
        if (form.get('bot_trap')) return jsonResponse({ error: 'Bot activity detected.' }, 403, env, origin);

        const username = (form.get('username') || '').toString().trim();
        const email = (form.get('email') || '').toString().trim();
        const password = (form.get('password') || '').toString();
        const institution = (form.get('institution') || '').toString().trim() || 'University of Technology';
        const education = (form.get('education') || '').toString().trim() || 'B.Sc. Computer Science';
        const achievements = (form.get('achievements') || '').toString().trim() || 'Active Student Member';

        if (!username || !email || password.length < 6) {
          return jsonResponse({ error: 'Username, email, and password (min 6 chars) are required.' }, 400, env, origin);
        }

        let avatar = 'default.png';
        const avatarFile = form.get('avatar');
        if (avatarFile && avatarFile instanceof File && avatarFile.name) {
          const res = await saveValidatedUpload(avatarFile, ALLOWED_IMAGES, env);
          if (res.error) return jsonResponse({ error: res.error }, 400, env, origin);
          if (res.key) avatar = res.key;
        }

        const hashed = await hashPassword(password);
        try {
          const insert = await env.DB.prepare(
            `INSERT INTO users (username, email, password, avatar, institution, education, achievements, is_admin)
             VALUES (?, ?, ?, ?, ?, ?, ?, 0)`
          )
            .bind(username, email, hashed, avatar, institution, education, achievements)
            .run();

          const userId = insert.meta.last_row_id;
          const token = await signToken({ user_id: userId, username, is_admin: 0 }, env.STUD4YOU_SECRET_KEY);
          ctx.waitUntil(logActivity(env, userId, 'Registered Account', request));
          return jsonResponse(
            { token, user: { id: userId, username, email, avatar, institution, education, achievements, is_admin: 0 } },
            201,
            env,
            origin,
            { 'Set-Cookie': `stud4you_token=${token}; HttpOnly; Path=/; SameSite=Lax; Max-Age=604800` }
          );
        } catch (err) {
          return jsonResponse({ error: 'Username or email already exists.' }, 409, env, origin);
        }
      }

      if (path === '/api/auth/login' && method === 'POST') {
        const { username, password } = await request.json();
        const user = await env.DB.prepare('SELECT id, username, email, password, avatar, is_admin FROM users WHERE username = ?')
          .bind((username || '').trim())
          .first();

        if (!user || !(await verifyPassword(password || '', user.password))) {
          return jsonResponse({ error: 'Invalid username or password.' }, 401, env, origin);
        }

        const token = await signToken({ user_id: user.id, username: user.username, is_admin: user.is_admin }, env.STUD4YOU_SECRET_KEY);
        ctx.waitUntil(logActivity(env, user.id, 'Signed In', request));
        return jsonResponse(
          { token, user: { id: user.id, username: user.username, email: user.email, avatar: user.avatar, is_admin: user.is_admin } },
          200,
          env,
          origin,
          { 'Set-Cookie': `stud4you_token=${token}; HttpOnly; Path=/; SameSite=Lax; Max-Age=604800` }
        );
      }

      if (path === '/api/auth/logout' && method === 'POST') {
        return jsonResponse({ ok: true }, 200, env, origin, {
          'Set-Cookie': 'stud4you_token=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0',
        });
      }

      // ── AUTH MIDDLEWARE FOR ALL PROTECTED ROUTES ────────────────────────────
      const session = await getSession(request, env);
      if (!session) return jsonResponse({ error: 'Unauthorized' }, 401, env, origin);

      if (path === '/api/auth/me' && method === 'GET') {
        const user = await env.DB.prepare(
          'SELECT id, username, email, avatar, bio, institution, education, achievements, is_admin FROM users WHERE id = ?'
        )
          .bind(session.user_id)
          .first();
        const unread = await env.DB.prepare('SELECT COUNT(*) as count FROM notifications WHERE user_id = ? AND is_read = 0')
          .bind(session.user_id)
          .first();
        return jsonResponse({ user, unread_notifs_count: unread?.count || 0 }, 200, env, origin);
      }

      // ── 3. FEED & POSTS ─────────────────────────────────────────────────────
      if (path === '/api/feed' && method === 'GET') {
        const { results: recentNotes } = await env.DB.prepare(
          `SELECT n.*, u.username FROM notes n JOIN users u ON n.user_id = u.id ORDER BY n.uploaded_at DESC LIMIT 10`
        ).all();

        const { results: posts } = await env.DB.prepare(
          `SELECT p.id, p.author_id, p.content, p.media_file, p.pdf_file, p.created_at, u.username, u.avatar,
                  (SELECT COUNT(*) FROM likes l WHERE l.post_id = p.id) as like_count,
                  EXISTS(SELECT 1 FROM likes l WHERE l.post_id = p.id AND l.user_id = ?) as user_liked
           FROM posts p JOIN users u ON p.author_id = u.id
           ORDER BY p.created_at DESC`
        )
          .bind(session.user_id)
          .all();

        const { results: allComments } = await env.DB.prepare(
          `SELECT c.id, c.post_id, c.content, u.username FROM comments c JOIN users u ON c.author_id = u.id ORDER BY c.created_at ASC`
        ).all();

        const commentMap = {};
        for (const c of allComments) {
          if (!commentMap[c.post_id]) commentMap[c.post_id] = [];
          commentMap[c.post_id].push(c);
        }

        const enriched = posts.map((p) => ({ ...p, comments: commentMap[p.id] || [] }));
        return jsonResponse({ recent_notes: recentNotes, posts: enriched }, 200, env, origin);
      }

      if (path === '/api/posts' && method === 'POST') {
        const form = await request.formData();
        const content = (form.get('content') || '').toString().trim();
        if (!content) return jsonResponse({ error: 'Post content cannot be empty.' }, 400, env, origin);

        const photoRes = await saveValidatedUpload(form.get('photo_file'), ALLOWED_IMAGES, env);
        if (photoRes.error) return jsonResponse({ error: `Picture upload failed: ${photoRes.error}` }, 400, env, origin);

        const pdfRes = await saveValidatedUpload(form.get('pdf_file'), ALLOWED_PDFS, env);
        if (pdfRes.error) return jsonResponse({ error: `PDF upload failed: ${pdfRes.error}` }, 400, env, origin);

        const insert = await env.DB.prepare('INSERT INTO posts (author_id, content, media_file, pdf_file) VALUES (?, ?, ?, ?)')
          .bind(session.user_id, content, photoRes.key, pdfRes.key)
          .run();

        ctx.waitUntil(logActivity(env, session.user_id, 'Published Post', request));
        return jsonResponse({ id: insert.meta.last_row_id, ok: true }, 201, env, origin);
      }

      const likeMatch = path.match(/^\/api\/posts\/(\d+)\/like$/);
      if (likeMatch && method === 'POST') {
        const postId = Number(likeMatch[1]);
        const post = await env.DB.prepare('SELECT author_id FROM posts WHERE id = ?').bind(postId).first();
        const existing = await env.DB.prepare('SELECT 1 FROM likes WHERE user_id = ? AND post_id = ?')
          .bind(session.user_id, postId)
          .first();

        if (existing) {
          await env.DB.prepare('DELETE FROM likes WHERE user_id = ? AND post_id = ?').bind(session.user_id, postId).run();
        } else {
          await env.DB.prepare('INSERT INTO likes (user_id, post_id) VALUES (?, ?)').bind(session.user_id, postId).run();
          if (post) ctx.waitUntil(createNotification(env, post.author_id, session.user_id, 'liked', postId));
        }
        return jsonResponse({ liked: !existing }, 200, env, origin);
      }

      const commentMatch = path.match(/^\/api\/posts\/(\d+)\/comment$/);
      if (commentMatch && method === 'POST') {
        const postId = Number(commentMatch[1]);
        const { content } = await request.json();
        if (!content?.trim()) return jsonResponse({ error: 'Comment cannot be empty.' }, 400, env, origin);

        const post = await env.DB.prepare('SELECT author_id FROM posts WHERE id = ?').bind(postId).first();
        await env.DB.prepare('INSERT INTO comments (post_id, author_id, content) VALUES (?, ?, ?)')
          .bind(postId, session.user_id, content.trim())
          .run();
        if (post) ctx.waitUntil(createNotification(env, post.author_id, session.user_id, 'commented', postId));
        return jsonResponse({ ok: true }, 201, env, origin);
      }

      // ── 4. PDF NOTES VAULT ──────────────────────────────────────────────────
      if (path === '/api/notes' && method === 'GET') {
        const { results } = await env.DB.prepare('SELECT * FROM notes WHERE user_id = ? ORDER BY uploaded_at DESC')
          .bind(session.user_id)
          .all();
        return jsonResponse({ notes: results }, 200, env, origin);
      }

      if (path === '/api/notes' && method === 'POST') {
        const form = await request.formData();
        const title = (form.get('title') || '').toString().trim();
        const subject = (form.get('subject') || '').toString().trim();
        const description = (form.get('description') || '').toString().trim();
        const pdfRes = await saveValidatedUpload(form.get('pdf_file'), ALLOWED_PDFS, env);
        if (pdfRes.error || !pdfRes.key) return jsonResponse({ error: pdfRes.error || 'Please select a valid PDF file.' }, 400, env, origin);

        await env.DB.prepare('INSERT INTO notes (user_id, title, subject, description, filename) VALUES (?, ?, ?, ?, ?)')
          .bind(session.user_id, title, subject, description, pdfRes.key)
          .run();
        ctx.waitUntil(logActivity(env, session.user_id, `Uploaded PDF Note: ${title}`, request));
        return jsonResponse({ ok: true, filename: pdfRes.key }, 201, env, origin);
      }

      // ── 5. PROFILES, FOLLOWERS & SEARCH ─────────────────────────────────────
      if (path === '/api/profile' && method === 'PUT') {
        const form = await request.formData();
        const bio = (form.get('bio') || '').toString().trim();
        const institution = (form.get('institution') || '').toString().trim();
        const education = (form.get('education') || '').toString().trim();
        const achievements = (form.get('achievements') || '').toString().trim();

        const avatarRes = await saveValidatedUpload(form.get('avatar'), ALLOWED_IMAGES, env);
        if (avatarRes.error) return jsonResponse({ error: avatarRes.error }, 400, env, origin);

        if (avatarRes.key) {
          await env.DB.prepare(
            'UPDATE users SET bio = ?, institution = ?, education = ?, achievements = ?, avatar = ? WHERE id = ?'
          )
            .bind(bio, institution, education, achievements, avatarRes.key, session.user_id)
            .run();
        } else {
          await env.DB.prepare('UPDATE users SET bio = ?, institution = ?, education = ?, achievements = ? WHERE id = ?')
            .bind(bio, institution, education, achievements, session.user_id)
            .run();
        }
        ctx.waitUntil(logActivity(env, session.user_id, 'Updated Profile Details', request));
        return jsonResponse({ ok: true }, 200, env, origin);
      }

      const profileMatch = path.match(/^\/api\/profile\/([^/]+)$/);
      if (profileMatch && method === 'GET') {
        const username = decodeURIComponent(profileMatch[1]);
        const profile = await env.DB.prepare(
          'SELECT id, username, email, avatar, bio, institution, education, achievements FROM users WHERE username = ?'
        )
          .bind(username)
          .first();
        if (!profile) return jsonResponse({ error: 'User not found' }, 404, env, origin);

        const followers = await env.DB.prepare('SELECT COUNT(*) as c FROM follows WHERE followed_id = ?').bind(profile.id).first();
        const following = await env.DB.prepare('SELECT COUNT(*) as c FROM follows WHERE follower_id = ?').bind(profile.id).first();
        const isFollowing = await env.DB.prepare('SELECT 1 FROM follows WHERE follower_id = ? AND followed_id = ?')
          .bind(session.user_id, profile.id)
          .first();

        return jsonResponse(
          { profile, followers_count: followers.c, following_count: following.c, is_following: !!isFollowing },
          200,
          env,
          origin
        );
      }

      const followMatch = path.match(/^\/api\/users\/(\d+)\/follow$/);
      if (followMatch && method === 'POST') {
        const targetId = Number(followMatch[1]);
        const exists = await env.DB.prepare('SELECT 1 FROM follows WHERE follower_id = ? AND followed_id = ?')
          .bind(session.user_id, targetId)
          .first();
        if (exists) {
          await env.DB.prepare('DELETE FROM follows WHERE follower_id = ? AND followed_id = ?')
            .bind(session.user_id, targetId)
            .run();
        } else {
          await env.DB.prepare('INSERT INTO follows (follower_id, followed_id) VALUES (?, ?)')
            .bind(session.user_id, targetId)
            .run();
          ctx.waitUntil(createNotification(env, targetId, session.user_id, 'followed'));
        }
        return jsonResponse({ is_following: !exists }, 200, env, origin);
      }

      if (path === '/api/search' && method === 'GET') {
        const q = (url.searchParams.get('q') || '').trim();
        if (!q) return jsonResponse({ results: [] }, 200, env, origin);
        const like = `%${q}%`;
        const { results } = await env.DB.prepare(
          `SELECT id, username, avatar, bio, institution, education, achievements
           FROM users WHERE username LIKE ? OR institution LIKE ? OR education LIKE ? OR achievements LIKE ?`
        )
          .bind(like, like, like, like)
          .all();
        return jsonResponse({ results }, 200, env, origin);
      }

      // ── 6. MESSAGES & NOTIFICATIONS ─────────────────────────────────────────
      if (path === '/api/messages' && method === 'GET') {
        const { results } = await env.DB.prepare(
          `SELECT DISTINCT u.id, u.username, u.avatar, u.institution
           FROM users u
           JOIN follows f ON (f.follower_id = u.id AND f.followed_id = ?) OR (f.followed_id = u.id AND f.follower_id = ?)
           WHERE u.id != ?`
        )
          .bind(session.user_id, session.user_id, session.user_id)
          .all();
        return jsonResponse({ contacts: results }, 200, env, origin);
      }

      const chatMatch = path.match(/^\/api\/messages\/(\d+)$/);
      if (chatMatch && method === 'GET') {
        const otherId = Number(chatMatch[1]);
        const otherUser = await env.DB.prepare('SELECT id, username, avatar, institution FROM users WHERE id = ?')
          .bind(otherId)
          .first();
        if (!otherUser) return jsonResponse({ error: 'User not found' }, 404, env, origin);
        const { results } = await env.DB.prepare(
          `SELECT * FROM messages WHERE (sender_id = ? AND receiver_id = ?) OR (sender_id = ? AND receiver_id = ?) ORDER BY timestamp ASC`
        )
          .bind(session.user_id, otherId, otherId, session.user_id)
          .all();
        return jsonResponse({ other_user: otherUser, messages: results }, 200, env, origin);
      }

      if (chatMatch && method === 'POST') {
        const otherId = Number(chatMatch[1]);
        const { content } = await request.json();
        if (!content?.trim()) return jsonResponse({ error: 'Message cannot be empty' }, 400, env, origin);
        await env.DB.prepare('INSERT INTO messages (sender_id, receiver_id, content) VALUES (?, ?, ?)')
          .bind(session.user_id, otherId, content.trim())
          .run();
        ctx.waitUntil(createNotification(env, otherId, session.user_id, 'messaged'));
        return jsonResponse({ ok: true }, 201, env, origin);
      }

      if (path === '/api/notifications' && method === 'GET') {
        const { results } = await env.DB.prepare(
          `SELECT n.*, u.username, u.avatar FROM notifications n JOIN users u ON n.actor_id = u.id
           WHERE n.user_id = ? ORDER BY n.timestamp DESC`
        )
          .bind(session.user_id)
          .all();
        return jsonResponse({ notifications: results }, 200, env, origin);
      }

      if (path === '/api/notifications/read' && method === 'POST') {
        await env.DB.prepare('UPDATE notifications SET is_read = 1 WHERE user_id = ?').bind(session.user_id).run();
        return jsonResponse({ ok: true }, 200, env, origin);
      }

      // ── 7. ADMIN PANEL ──────────────────────────────────────────────────────
      if (path.startsWith('/api/admin/')) {
        if (!session.is_admin) return jsonResponse({ error: 'Forbidden' }, 403, env, origin);

        if (path === '/api/admin/dashboard' && method === 'GET') {
          const q = (url.searchParams.get('q') || '').trim();
          let usersQuery;
          if (q) {
            const like = `%${q}%`;
            usersQuery = env.DB.prepare(
              'SELECT id, username, email, avatar, institution, education, is_admin FROM users WHERE username LIKE ? OR email LIKE ? OR education LIKE ?'
            ).bind(like, like, like);
          } else {
            usersQuery = env.DB.prepare('SELECT id, username, email, avatar, institution, education, is_admin FROM users');
          }
          const { results: users } = await usersQuery.all();
          const { results: activities } = await env.DB.prepare(
            `SELECT a.action, u.username, a.ip_address, a.timestamp
             FROM activities a JOIN users u ON a.user_id = u.id ORDER BY a.timestamp DESC LIMIT 50`
          ).all();
          return jsonResponse({ users, activities }, 200, env, origin);
        }

        const delMatch = path.match(/^\/api\/admin\/users\/(\d+)$/);
        if (delMatch && method === 'DELETE') {
          const uid = Number(delMatch[1]);
          const u = await env.DB.prepare('SELECT username FROM users WHERE id = ?').bind(uid).first();
          if (u && u.username !== 'shoyab55555') {
            await env.DB.prepare('DELETE FROM users WHERE id = ?').bind(uid).run();
          }
          return jsonResponse({ ok: true }, 200, env, origin);
        }
      }

      return jsonResponse({ error: 'Route not found' }, 404, env, origin);
    } catch (err) {
      return jsonResponse({ error: err.message || 'Internal Server Error' }, 500, env, origin);
    }
  },
};