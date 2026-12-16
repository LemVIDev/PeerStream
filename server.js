const express = require('express');
const http = require('http');
const path = require('path');
const crypto = require('crypto');
const { Server } = require('socket.io');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const geo = require('geoip-country');

// Never let one bad packet take the whole server down
process.on('uncaughtException', (err) => console.error('[uncaughtException]', err));
process.on('unhandledRejection', (err) => console.error('[unhandledRejection]', err));

const app = express();
app.set('trust proxy', 1);

const PUBLIC_DIR = path.join(__dirname, 'public');

const ALLOWED_ORIGINS = [
  'https://peerstream.onrender.com',
  'http://localhost:3000',
  'http://127.0.0.1:3000'
];

if (process.env.ALLOWED_ORIGIN) {
  ALLOWED_ORIGINS.push(process.env.ALLOWED_ORIGIN.trim());
}

// How many proxy hops sit in front of this app (Render = 1 by default).
// The real client IP is the Nth entry from the END of X-Forwarded-For,
// because the client controls everything at the start of that header.
const CLIENT_IP_HOPS = Math.max(1, parseInt(process.env.CLIENT_IP_HOPS || '1', 10) || 1);
const DEBUG_IP = process.env.DEBUG_IP === '1';

// Security headers & Content Security Policy
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        // TODO: remove 'unsafe-inline' once the inline <script> in index.html
        // is moved to public/app.js and loaded with <script src="/app.js">
        scriptSrc: ["'self'", "'unsafe-inline'", 'https://cdn.socket.io', 'https://cdn.jsdelivr.net'],
        styleSrc: ["'self'", "'unsafe-inline'"],
        connectSrc: [
          "'self'",
          'https://peerstream.onrender.com',
          'wss://peerstream.onrender.com',
          'http://localhost:3000',
          'ws://localhost:3000',
          'https://cdn.socket.io',
          'https://cdn.jsdelivr.net',
          'https://api.mymemory.translated.net'
        ],
        mediaSrc: ["'self'", 'blob:', 'mediastream:'],
        imgSrc: ["'self'", 'data:', 'blob:', 'https://*.giphy.com'],
        frameAncestors: ["'none'"]
      }
    },
    crossOriginEmbedderPolicy: false
  })
);

// Only this site may use the camera and microphone
app.use((_req, res, next) => {
  res.setHeader('Permissions-Policy', 'camera=(self), microphone=(self)');
  next();
});

// Basic HTTP rate limit per IP
app.use(
  rateLimit({
    windowMs: 60 * 1000,
    limit: 120,
    standardHeaders: true,
    legacyHeaders: false
  })
);

app.use(
  cors({
    origin(origin, callback) {
      if (!origin || ALLOWED_ORIGINS.includes(origin)) {
        callback(null, true);
      } else {
        callback(new Error('Origin not allowed by CORS'));
      }
    },
    methods: ['GET', 'POST']
  })
);

// Serve ONLY the public folder (server.js and package.json are no longer downloadable)
app.use(express.static(PUBLIC_DIR));

// Safety & rate-limit configuration
const MAX_CONNECTIONS_PER_IP = 3;
const MATCH_COOLDOWN_MS = 1500;
const CHAT_WINDOW_MS = 3000;
const CHAT_MAX_MESSAGES = 5;
const BAN_DURATION_MS = 60 * 60 * 1000; // 1 hour
const REPORT_WINDOW_MS = 15 * 60 * 1000; // 15 minutes
const REPORTS_TO_BAN = 3;
const BLOCK_PAIR_DURATION_MS = 24 * 60 * 60 * 1000; // 24 hours
const VALID_REPORT_REASONS = new Set(['explicit', 'underage', 'harassment', 'spam']);
const SEVERE_REPORT_REASONS = new Set(['explicit', 'underage']);
const normEmoji = (e) => String(e).replace(/\uFE0F/g, '');
const REACTION_MAP = new Map(
  ['👍', '❤️', '😂', '😮', '😢', '🔥', '👏', '🎉'].map((e) => [normEmoji(e), e])
);
const ALLOWED_GAMES = new Set(['wyr', 'truths']);
const GIF_HOST = /^media[0-9]*\.giphy\.com$/;
const waitSamples = []; // recent queue wait times (ms), used for the wait estimate

// In-memory state stores & anonymized audit log
let waitingQueue = []; // { socketId, ip, interests }
const bannedIps = new Map(); // ip -> expiresAt
const reportStrikes = new Map(); // targetIp -> Map<reporterIp, timestamp>
const blockedPairs = new Map(); // "ipA|ipB" -> expiresAt
const blockedSocketPairs = new Map(); // "idA|idB" -> expiresAt
const moderationAuditLog = []; // Capped at 200 anonymized entries
const AUDIT_SALT = crypto.randomBytes(16).toString('hex');

function hashIdentifier(value) {
  if (!value || value === 'unknown') return 'anon';
  return crypto
    .createHash('sha256')
    .update(`${AUDIT_SALT}:${value}`)
    .digest('hex')
    .slice(0, 12);
}

function logAuditEvent(event) {
  const entry = {
    ts: new Date().toISOString(),
    ...event
  };
  moderationAuditLog.push(entry);
  if (moderationAuditLog.length > 200) {
    moderationAuditLog.shift();
  }
  console.log('[AUDIT]', JSON.stringify(entry));
}

// Treat any non-plain-object payload (null, string, array...) as an empty object
function safePayload(p) {
  return p && typeof p === 'object' && !Array.isArray(p) ? p : {};
}

// Sliding-window limiter usable for any socket event
function allow(socket, key, max, windowMs) {
  const now = Date.now();
  const buckets = (socket.data.buckets = socket.data.buckets || {});
  const recent = (buckets[key] || []).filter((t) => now - t < windowMs);
  if (recent.length >= max) {
    buckets[key] = recent;
    return false;
  }
  recent.push(now);
  buckets[key] = recent;
  return true;
}

// Wrap handlers so an unexpected error is logged instead of crashing the process
function guard(handler) {
  return (...args) => {
    try {
      handler(...args);
    } catch (err) {
      console.error('[handler error]', err);
    }
  };
}

function sanitizeCountry(raw) {
  return typeof raw === 'string' && /^[a-z]{2}$/i.test(raw.trim())
    ? raw.trim().toUpperCase()
    : null;
}

function countryCompatible(seekerWant, seekerCountry, other) {
  if (seekerWant && other.country !== seekerWant) return false;
  if (other.wantCountry && seekerCountry !== other.wantCountry) return false;
  return true;
}

function estimateWaitSeconds() {
  if (waitSamples.length < 3) return null;
  const sorted = [...waitSamples].sort((a, b) => a - b);
  return Math.max(1, Math.round(sorted[Math.floor(sorted.length / 2)] / 1000));
}

// Only Giphy media URLs may be sent as GIFs (no tracking pixels or arbitrary links)
function isValidGifUrl(u) {
  if (typeof u !== 'string' || u.length > 400) return false;
  try {
    const url = new URL(u);
    return (
      url.protocol === 'https:' &&
      !url.username &&
      !url.password &&
      GIF_HOST.test(url.hostname) &&
      /^\/media\/[A-Za-z0-9._=\/-]+\.(gif|webp)$/.test(url.pathname)
    );
  } catch {
    return false;
  }
}

app.get('/health', (_req, res) => {
  res.json({
    status: 'ok',
    service: 'PeerStream Signaling Server',
    moderationEventsLogged: moderationAuditLog.length
  });
});

app.get('/', (_req, res) => {
  res.sendFile(path.join(PUBLIC_DIR, 'index.html'));
});

// GIF search proxy: keeps the Giphy API key on the server
const gifLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 20,
  standardHeaders: true,
  legacyHeaders: false
});

app.get('/api/gifs', gifLimiter, async (req, res) => {
  const key = process.env.GIPHY_API_KEY;
  if (!key) return res.status(503).json({ error: 'GIFs are not configured' });

  const q = String(req.query.q || '').trim().slice(0, 50);
  if (q && SEVERE_ABUSE_PATTERN.test(q)) return res.json({ gifs: [] });

  const params = new URLSearchParams({ api_key: key, limit: '18', rating: 'pg', lang: 'en' });
  if (q) params.set('q', q);

  try {
    const r = await fetch(
      `https://api.giphy.com/v1/gifs/${q ? 'search' : 'trending'}?${params}`,
      { signal: AbortSignal.timeout(5000) }
    );
    if (!r.ok) return res.status(502).json({ error: 'GIF service error' });
    const body = await r.json();
    const gifs = (Array.isArray(body.data) ? body.data : [])
      .map((g) => ({
        id: String(g.id),
        preview: g.images && g.images.fixed_width_small && g.images.fixed_width_small.url,
        url: g.images && g.images.fixed_height && g.images.fixed_height.url
      }))
      .filter((g) => isValidGifUrl(g.url) && isValidGifUrl(g.preview));
    return res.json({ gifs });
  } catch {
    return res.status(502).json({ error: 'GIF service unavailable' });
  }
});

// Generic error handler: never leak stack traces to visitors
// eslint-disable-next-line no-unused-vars
app.use((err, _req, res, _next) => {
  console.error('[express error]', err && err.message);
  res.status(err && err.message === 'Origin not allowed by CORS' ? 403 : 500).json({
    error: 'Request failed'
  });
});

const server = http.createServer(app);
const io = new Server(server, {
  maxHttpBufferSize: 1e5, // 100 KB max packet size
  cors: {
    origin: ALLOWED_ORIGINS,
    methods: ['GET', 'POST']
  }
});

// Chat link & profanity filters
const URL_PATTERN =
  /(https?:\/\/|www\.|\b[a-z0-9-]+\.(com|net|org|io|gg|me|xyz|tv|co|uk|ph|info|biz|app|dev|link|site|online|club|vip|tk|ml|ga|cf|gq|ly|to)\b)/i;

const SEVERE_ABUSE_PATTERN =
  /\b(nigger|nigga|faggot|fag|retard|kys|kill yourself|child porn|cp\b|rape)\b/i;

const MILD_PROFANITY_PATTERN =
  /\b(fuck|fucking|fucker|shit|bitch|asshole|dick|pussy|cunt|whore|slut)\b/gi;

function filterChatMessage(rawText) {
  const trimmed = String(rawText || '').trim().slice(0, 500);
  if (!trimmed) {
    return { allowed: false, reason: null };
  }
  if (URL_PATTERN.test(trimmed)) {
    return {
      allowed: false,
      reason: 'Links and external websites are blocked for safety.'
    };
  }
  if (SEVERE_ABUSE_PATTERN.test(trimmed)) {
    return {
      allowed: false,
      reason: 'Message blocked by community safety filter.'
    };
  }
  const masked = trimmed.replace(MILD_PROFANITY_PATTERN, (word) =>
    word[0] + '*'.repeat(Math.max(2, word.length - 1))
  );
  return { allowed: true, text: masked };
}

function getClientIp(socket) {
  const forwarded = socket.handshake.headers['x-forwarded-for'];
  if (typeof forwarded === 'string' && forwarded.length > 0) {
    const parts = forwarded
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    if (DEBUG_IP) console.log('[DEBUG_IP] x-forwarded-for =', forwarded);
    if (parts.length > 0) {
      // Count from the END: entries at the start are client-controlled and spoofable
      const idx = Math.max(0, parts.length - CLIENT_IP_HOPS);
      return parts[idx];
    }
  }
  return socket.handshake.address || 'unknown';
}

function getBanRemainingMinutes(ip) {
  const expiresAt = bannedIps.get(ip);
  if (!expiresAt) return 0;
  if (Date.now() >= expiresAt) {
    bannedIps.delete(ip);
    return 0;
  }
  return Math.ceil((expiresAt - Date.now()) / 60000);
}

function makePairKey(a, b) {
  return [a, b].sort().join('|');
}

function isBlocked(socketA, socketB) {
  const now = Date.now();
  const sockKey = makePairKey(socketA.id, socketB.id);
  const sockExpiry = blockedSocketPairs.get(sockKey);
  if (sockExpiry) {
    if (now < sockExpiry) return true;
    blockedSocketPairs.delete(sockKey);
  }

  if (socketA.data.ip && socketB.data.ip && socketA.data.ip !== socketB.data.ip) {
    const ipKey = makePairKey(socketA.data.ip, socketB.data.ip);
    const ipExpiry = blockedPairs.get(ipKey);
    if (ipExpiry) {
      if (now < ipExpiry) return true;
      blockedPairs.delete(ipKey);
    }
  }
  return false;
}

function blockPair(socketA, socketB) {
  const expiresAt = Date.now() + BLOCK_PAIR_DURATION_MS;
  blockedSocketPairs.set(makePairKey(socketA.id, socketB.id), expiresAt);
  if (socketA.data.ip && socketB.data.ip && socketA.data.ip !== socketB.data.ip) {
    blockedPairs.set(makePairKey(socketA.data.ip, socketB.data.ip), expiresAt);
  }
}

function disconnectBannedIp(targetIp, banReasonText) {
  for (const [, s] of io.sockets.sockets) {
    if (s.data.ip === targetIp) {
      removeFromQueue(s.id);
      leaveRoom(s, true);
      s.emit('banned', banReasonText);
      s.disconnect(true);
    }
  }
}

function recordReport(reporterSocket, targetSocket, rawReason) {
  const reason = VALID_REPORT_REASONS.has(rawReason) ? rawReason : 'harassment';
  blockPair(reporterSocket, targetSocket);

  const reporterIp = reporterSocket.data.ip;
  const targetIp = targetSocket.data.ip;
  const reporterHash = hashIdentifier(reporterIp);
  const targetHash = hashIdentifier(targetIp);

  logAuditEvent({
    action: 'user_report',
    reason,
    reporter: reporterHash,
    target: targetHash
  });

  // Avoid self-banning when testing multiple tabs on the same Wi-Fi
  if (!reporterIp || !targetIp || reporterIp === targetIp) {
    return 'received';
  }

  const now = Date.now();

  // Severe violations trigger an immediate 1-strike suspension
  if (SEVERE_REPORT_REASONS.has(reason)) {
    bannedIps.set(targetIp, now + BAN_DURATION_MS);
    reportStrikes.delete(targetIp);
    logAuditEvent({
      action: 'instant_ban',
      reason,
      target: targetHash,
      durationMins: 60
    });
    disconnectBannedIp(
      targetIp,
      `You have been suspended for 1 hour due to a severe safety violation (${reason}).`
    );
    return 'action-taken';
  }

  let strikes = reportStrikes.get(targetIp);
  if (!strikes) {
    strikes = new Map();
    reportStrikes.set(targetIp, strikes);
  }

  for (const [rIp, ts] of strikes.entries()) {
    if (now - ts > REPORT_WINDOW_MS) {
      strikes.delete(rIp);
    }
  }

  strikes.set(reporterIp, now);

  if (strikes.size >= REPORTS_TO_BAN) {
    bannedIps.set(targetIp, now + BAN_DURATION_MS);
    reportStrikes.delete(targetIp);
    logAuditEvent({
      action: 'auto_ban',
      reason,
      target: targetHash,
      durationMins: 60
    });
    disconnectBannedIp(
      targetIp,
      'You have been suspended for 1 hour due to multiple user reports.'
    );
    return 'action-taken';
  }
  return 'received';
}

function isValidSignalPayload(data) {
  if (!data || typeof data !== 'object') return false;
  if (data.sdp) {
    return (
      typeof data.sdp === 'object' &&
      ['offer', 'answer'].includes(data.sdp.type) &&
      typeof data.sdp.sdp === 'string' &&
      data.sdp.sdp.length < 65536
    );
  }
  if (data.candidate) {
    return (
      typeof data.candidate === 'object' &&
      typeof data.candidate.candidate === 'string' &&
      data.candidate.candidate.length < 4096
    );
  }
  return false;
}

function sanitizeInterests(raw) {
  if (!Array.isArray(raw)) return [];
  return raw
    .slice(0, 6)
    .map((t) => String(t).trim().toLowerCase().replace(/[^a-z0-9_-]/g, '').slice(0, 24))
    .filter(Boolean);
}

function broadcastOnlineCount() {
  io.emit('online-count', io.engine.clientsCount);
}

function removeFromQueue(socketId) {
  waitingQueue = waitingQueue.filter((entry) => entry.socketId !== socketId);
}

function findPartner(socket, interests = [], wantCountry = null) {
  removeFromQueue(socket.id);

  waitingQueue = waitingQueue.filter((entry) => {
    const s = io.sockets.sockets.get(entry.socketId);
    return s && s.connected && entry.socketId !== socket.id;
  });

  const eligibleEntries = waitingQueue.filter((entry) => {
    const candidate = io.sockets.sockets.get(entry.socketId);
    return (
      candidate &&
      candidate.connected &&
      !isBlocked(socket, candidate) &&
      countryCompatible(wantCountry, socket.data.country, entry)
    );
  });

  if (eligibleEntries.length === 0) {
    waitingQueue.push({
      socketId: socket.id,
      ip: socket.data.ip,
      interests,
      country: socket.data.country,
      wantCountry,
      joinedAt: Date.now()
    });
    socket.emit('waiting', {
      waitingCount: waitingQueue.length,
      estimateSeconds: estimateWaitSeconds()
    });
    return;
  }

  let chosenEntry = null;
  if (interests.length > 0) {
    chosenEntry =
      eligibleEntries.find((entry) =>
        entry.interests.some((tag) => interests.includes(tag))
      ) || null;
  }

  if (!chosenEntry) {
    chosenEntry = eligibleEntries[0];
  }

  removeFromQueue(chosenEntry.socketId);
  if (chosenEntry.joinedAt) {
    waitSamples.push(Date.now() - chosenEntry.joinedAt);
    if (waitSamples.length > 30) waitSamples.shift();
  }
  const partnerSocket = io.sockets.sockets.get(chosenEntry.socketId);

  if (!partnerSocket || !partnerSocket.connected) {
    findPartner(socket, interests, wantCountry);
    return;
  }

  const sharedInterests = interests.filter((tag) =>
    chosenEntry.interests.includes(tag)
  );

  const roomId = `${partnerSocket.id}#${socket.id}`;
  partnerSocket.join(roomId);
  socket.join(roomId);

  partnerSocket.data.roomId = roomId;
  partnerSocket.data.partnerId = socket.id;
  socket.data.roomId = roomId;
  socket.data.partnerId = partnerSocket.id;

  partnerSocket.emit('matched', {
    roomId,
    initiator: true,
    sharedInterests
  });

  socket.emit('matched', {
    roomId,
    initiator: false,
    sharedInterests
  });
}

function leaveRoom(socket, notifyPartner = true) {
  const roomId = socket.data.roomId;
  if (!roomId) return;

  // Notify first, while the partner is still in the room
  if (notifyPartner) {
    socket.to(roomId).emit('partner-left');
  }

  // Clear the partner's side too, so they can't act on a stale partner
  const partner = socket.data.partnerId
    ? io.sockets.sockets.get(socket.data.partnerId)
    : null;
  if (partner && partner.data.roomId === roomId) {
    partner.leave(roomId);
    partner.data.roomId = null;
    partner.data.partnerId = null;
  }

  socket.leave(roomId);
  socket.data.roomId = null;
  socket.data.partnerId = null;
}

io.use((socket, next) => {
  // Block non-browser clients that present a foreign Origin
  const origin = socket.handshake.headers.origin;
  if (origin && !ALLOWED_ORIGINS.includes(origin)) {
    return next(new Error('FORBIDDEN: Origin not allowed.'));
  }

  const ip = getClientIp(socket);
  socket.data.ip = ip;
  try {
    const g = geo.lookup(ip);
    socket.data.country = g && g.country ? g.country : null;
  } catch {
    socket.data.country = null;
  }
  socket.data.lastMatchTime = 0;
  socket.data.msgTimestamps = [];
  socket.data.buckets = {};

  const banMins = getBanRemainingMinutes(ip);
  if (banMins > 0) {
    return next(
      new Error(`BANNED: Temporarily suspended for ${banMins} more minute(s) due to safety violations.`)
    );
  }

  let activeFromIp = 0;
  for (const [, s] of io.sockets.sockets) {
    if (s.data.ip === ip) activeFromIp += 1;
  }

  if (activeFromIp >= MAX_CONNECTIONS_PER_IP) {
    return next(
      new Error('TOO_MANY_CONNECTIONS: Maximum 3 open tabs allowed per network.')
    );
  }

  return next();
});

io.on('connection', (socket) => {
  broadcastOnlineCount();

  socket.on(
    'find-match',
    guard((rawPayload) => {
      const payload = safePayload(rawPayload);

      if (getBanRemainingMinutes(socket.data.ip) > 0) {
        socket.disconnect(true);
        return;
      }

      const now = Date.now();
      if (now - socket.data.lastMatchTime < MATCH_COOLDOWN_MS) {
        socket.emit('rate-limited', 'Please wait a moment before searching again.');
        return;
      }
      socket.data.lastMatchTime = now;

      const interests = sanitizeInterests(payload.interests);
      leaveRoom(socket, true);
      findPartner(socket, interests, sanitizeCountry(payload.country));
    })
  );

  socket.on(
    'signal',
    guard((data) => {
      if (!allow(socket, 'signal', 100, 10000)) return;
      const roomId = socket.data.roomId;
      if (!roomId || !isValidSignalPayload(data)) return;
      socket.to(roomId).emit('signal', data);
    })
  );

  socket.on(
    'chat-message',
    guard((rawText, ack) => {
      const roomId = socket.data.roomId;
      if (!roomId) return;

      const now = Date.now();
      socket.data.msgTimestamps = socket.data.msgTimestamps.filter(
        (ts) => now - ts < CHAT_WINDOW_MS
      );

      if (socket.data.msgTimestamps.length >= CHAT_MAX_MESSAGES) {
        socket.emit('rate-limited', 'You are sending messages too fast.');
        if (typeof ack === 'function') ack({ ok: false });
        return;
      }

      const result = filterChatMessage(rawText);
      if (!result.allowed) {
        if (result.reason) {
          socket.emit('chat-blocked', result.reason);
        }
        if (typeof ack === 'function') ack({ ok: false });
        return;
      }

      socket.data.msgTimestamps.push(now);
      socket.to(roomId).emit('chat-message', result.text);
      if (typeof ack === 'function') ack({ ok: true, text: result.text });
    })
  );

  socket.on(
    'typing',
    guard((isTyping) => {
      if (!allow(socket, 'typing', 10, 5000)) return;
      const roomId = socket.data.roomId;
      if (roomId) {
        socket.to(roomId).emit('typing', Boolean(isTyping));
      }
    })
  );

  socket.on(
    'reaction',
    guard((emoji) => {
      if (!allow(socket, 'reaction', 10, 5000)) return;
      const roomId = socket.data.roomId;
      if (!roomId || typeof emoji !== 'string' || emoji.length > 16) return;
      const canonical = REACTION_MAP.get(normEmoji(emoji));
      if (canonical) socket.to(roomId).emit('reaction', canonical);
    })
  );

  // Generic relay for in-call games (Would You Rather, Two Truths and a Lie)
  socket.on(
    'game-msg',
    guard((raw) => {
      if (!allow(socket, 'game', 20, 10000)) return;
      const roomId = socket.data.roomId;
      const p = safePayload(raw);
      if (!roomId || !ALLOWED_GAMES.has(p.game)) return;
      const step = typeof p.step === 'string' ? p.step.replace(/[^a-z_]/g, '').slice(0, 20) : '';
      if (!step) return;

      let data = null;
      if (typeof p.data === 'string') {
        const r = filterChatMessage(p.data);
        if (!r.allowed) {
          if (r.reason) socket.emit('chat-blocked', r.reason);
          return;
        }
        data = r.text.slice(0, 200);
      } else if (Number.isInteger(p.data) && p.data >= 0 && p.data <= 10) {
        data = p.data;
      }
      socket.to(roomId).emit('game-msg', { game: p.game, step, data });
    })
  );

  socket.on(
    'chat-gif',
    guard((url, ack) => {
      const reply = (v) => typeof ack === 'function' && ack(v);
      const roomId = socket.data.roomId;
      if (!roomId) return;

      const now = Date.now();
      socket.data.msgTimestamps = socket.data.msgTimestamps.filter(
        (ts) => now - ts < CHAT_WINDOW_MS
      );
      if (socket.data.msgTimestamps.length >= CHAT_MAX_MESSAGES) {
        socket.emit('rate-limited', 'You are sending messages too fast.');
        return reply({ ok: false });
      }
      if (!isValidGifUrl(url)) return reply({ ok: false });

      socket.data.msgTimestamps.push(now);
      socket.to(roomId).emit('chat-gif', url);
      return reply({ ok: true, url });
    })
  );

  socket.on(
    'skip',
    guard((rawPayload) => {
      const payload = safePayload(rawPayload);

      const now = Date.now();
      if (now - socket.data.lastMatchTime < MATCH_COOLDOWN_MS) {
        socket.emit('rate-limited', 'Please wait a moment before skipping again.');
        return;
      }
      socket.data.lastMatchTime = now;

      const interests = sanitizeInterests(payload.interests);
      leaveRoom(socket, true);
      findPartner(socket, interests, sanitizeCountry(payload.country));
    })
  );

  socket.on(
    'report-partner',
    guard((rawPayload) => {
      const payload = safePayload(rawPayload);

      if (!allow(socket, 'report', 3, 60000)) {
        socket.emit('rate-limited', 'You are reporting too fast.');
        return;
      }

      const partnerId = socket.data.partnerId;
      const targetSocket = partnerId ? io.sockets.sockets.get(partnerId) : null;

      let status = 'no-partner';
      if (targetSocket) {
        status = recordReport(socket, targetSocket, payload.reason);
      }
      socket.emit('report-result', { status });

      const interests = sanitizeInterests(payload.interests);
      leaveRoom(socket, true);
      socket.data.lastMatchTime = Date.now();
      findPartner(socket, interests, sanitizeCountry(payload.country));
    })
  );

  socket.on(
    'stop',
    guard(() => {
      removeFromQueue(socket.id);
      leaveRoom(socket, true);
    })
  );

  socket.on(
    'disconnect',
    guard(() => {
      removeFromQueue(socket.id);
      leaveRoom(socket, true);
      broadcastOnlineCount();
    })
  );
});

// Periodically purge expired entries so memory can't grow forever
setInterval(() => {
  const now = Date.now();
  for (const store of [bannedIps, blockedPairs, blockedSocketPairs]) {
    for (const [key, expiresAt] of store) {
      if (now >= expiresAt) store.delete(key);
    }
  }
  for (const [ip, strikes] of reportStrikes) {
    for (const [reporter, ts] of strikes) {
      if (now - ts > REPORT_WINDOW_MS) strikes.delete(reporter);
    }
    if (strikes.size === 0) reportStrikes.delete(ip);
  }
}, 5 * 60 * 1000).unref();

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => {
  console.log(`PeerStream server listening on port ${PORT}`);
});
