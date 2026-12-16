const express = require('express');
const http = require('http');
const path = require('path');
const crypto = require('crypto');
const { Server } = require('socket.io');
const cors = require('cors');
const helmet = require('helmet');

const app = express();
app.set('trust proxy', 1);

const ALLOWED_ORIGINS = [
  'https://peerstream.onrender.com',
  'http://localhost:3000',
  'http://127.0.0.1:3000'
];

if (process.env.ALLOWED_ORIGIN) {
  ALLOWED_ORIGINS.push(process.env.ALLOWED_ORIGIN.trim());
}

// Security headers & Content Security Policy
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", "'unsafe-inline'", 'https://cdn.socket.io'],
        styleSrc: ["'self'", "'unsafe-inline'"],
        connectSrc: [
          "'self'",
          'https://peerstream.onrender.com',
          'wss://peerstream.onrender.com',
          'http://localhost:3000',
          'ws://localhost:3000',
          'https://cdn.socket.io'
        ],
        mediaSrc: ["'self'", 'blob:', 'mediastream:'],
        imgSrc: ["'self'", 'data:', 'blob:'],
        frameAncestors: ["'none'"]
      }
    },
    crossOriginEmbedderPolicy: false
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

app.use(express.static(__dirname));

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

app.get('/health', (_req, res) => {
  res.json({
    status: 'ok',
    service: 'PeerStream Signaling Server',
    moderationEventsLogged: moderationAuditLog.length
  });
});

app.get('/', (_req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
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
    return forwarded.split(',')[0].trim();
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
    return;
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
    return;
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
  }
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

function findPartner(socket, interests = []) {
  removeFromQueue(socket.id);

  waitingQueue = waitingQueue.filter((entry) => {
    const s = io.sockets.sockets.get(entry.socketId);
    return s && s.connected && entry.socketId !== socket.id;
  });

  const eligibleEntries = waitingQueue.filter((entry) => {
    const candidate = io.sockets.sockets.get(entry.socketId);
    return candidate && candidate.connected && !isBlocked(socket, candidate);
  });

  if (eligibleEntries.length === 0) {
    waitingQueue.push({ socketId: socket.id, ip: socket.data.ip, interests });
    socket.emit('waiting');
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
  const partnerSocket = io.sockets.sockets.get(chosenEntry.socketId);

  if (!partnerSocket || !partnerSocket.connected) {
    findPartner(socket, interests);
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

  if (notifyPartner) {
    socket.to(roomId).emit('partner-left');
  }
  socket.leave(roomId);
  socket.data.roomId = null;
  socket.data.partnerId = null;
}

io.use((socket, next) => {
  const ip = getClientIp(socket);
  socket.data.ip = ip;
  socket.data.lastMatchTime = 0;
  socket.data.msgTimestamps = [];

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

  socket.on('find-match', (payload = {}) => {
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
    findPartner(socket, interests);
  });

  socket.on('signal', (data) => {
    const roomId = socket.data.roomId;
    if (!roomId || !isValidSignalPayload(data)) return;
    socket.to(roomId).emit('signal', data);
  });

  socket.on('chat-message', (rawText, ack) => {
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
  });

  socket.on('typing', (isTyping) => {
    const roomId = socket.data.roomId;
    if (roomId) {
      socket.to(roomId).emit('typing', Boolean(isTyping));
    }
  });

  socket.on('skip', (payload = {}) => {
    const now = Date.now();
    if (now - socket.data.lastMatchTime < MATCH_COOLDOWN_MS) {
      socket.emit('rate-limited', 'Please wait a moment before skipping again.');
      return;
    }
    socket.data.lastMatchTime = now;

    const interests = sanitizeInterests(payload.interests);
    leaveRoom(socket, true);
    findPartner(socket, interests);
  });

  socket.on('report-partner', (payload = {}) => {
    const partnerId = socket.data.partnerId;
    const targetSocket = partnerId ? io.sockets.sockets.get(partnerId) : null;

    if (targetSocket) {
      recordReport(socket, targetSocket, payload.reason);
    }

    const interests = sanitizeInterests(payload.interests);
    leaveRoom(socket, true);
    socket.data.lastMatchTime = Date.now();
    findPartner(socket, interests);
  });

  socket.on('stop', () => {
    removeFromQueue(socket.id);
    leaveRoom(socket, true);
  });

  socket.on('disconnect', () => {
    removeFromQueue(socket.id);
    leaveRoom(socket, true);
    broadcastOnlineCount();
  });
});

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => {
  console.log(`PeerStream server listening on port ${PORT}`);
});
