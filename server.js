const express = require('express');
const http = require('http');
const path = require('path');
const { Server } = require('socket.io');
const cors = require('cors');

const app = express();
app.use(cors());

// Serve index.html and static assets directly on peerstream.onrender.com
app.use(express.static(__dirname));

app.get('/health', (_req, res) => {
  res.json({ status: 'ok', service: 'PeerStream Signaling Server' });
});

app.get('/', (_req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

const server = http.createServer(app);
const io = new Server(server, {
  cors: {
    origin: '*',
    methods: ['GET', 'POST']
  }
});

// Queue entries: { socketId: string, interests: string[] }
let waitingQueue = [];

function broadcastOnlineCount() {
  io.emit('online-count', io.engine.clientsCount);
}

function removeFromQueue(socketId) {
  waitingQueue = waitingQueue.filter((entry) => entry.socketId !== socketId);
}

function findPartner(socket, interests = []) {
  removeFromQueue(socket.id);

  // Remove any disconnected sockets from the waiting queue
  waitingQueue = waitingQueue.filter((entry) => {
    const s = io.sockets.sockets.get(entry.socketId);
    return s && s.connected && entry.socketId !== socket.id;
  });

  if (waitingQueue.length === 0) {
    waitingQueue.push({ socketId: socket.id, interests });
    socket.emit('waiting');
    return;
  }

  // Prefer a waiting user who shares at least one interest tag
  let matchIndex = -1;
  if (interests.length > 0) {
    matchIndex = waitingQueue.findIndex((entry) =>
      entry.interests.some((tag) => interests.includes(tag))
    );
  }

  // Fallback to the longest-waiting user in the queue
  if (matchIndex === -1) {
    matchIndex = 0;
  }

  const [partnerEntry] = waitingQueue.splice(matchIndex, 1);
  const partnerSocket = io.sockets.sockets.get(partnerEntry.socketId);

  if (!partnerSocket || !partnerSocket.connected) {
    findPartner(socket, interests);
    return;
  }

  const sharedInterests = interests.filter((tag) =>
    partnerEntry.interests.includes(tag)
  );

  const roomId = `${partnerSocket.id}#${socket.id}`;
  partnerSocket.join(roomId);
  socket.join(roomId);
  partnerSocket.data.roomId = roomId;
  socket.data.roomId = roomId;

  // First user creates the WebRTC offer (initiator: true)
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
}

io.on('connection', (socket) => {
  broadcastOnlineCount();

  socket.on('find-match', (payload = {}) => {
    const interests = Array.isArray(payload.interests)
      ? payload.interests.map((t) => String(t).trim().toLowerCase()).filter(Boolean)
      : [];
    leaveRoom(socket, true);
    findPartner(socket, interests);
  });

  socket.on('signal', (data) => {
    const roomId = socket.data.roomId;
    if (roomId) {
      socket.to(roomId).emit('signal', data);
    }
  });

  socket.on('chat-message', (text) => {
    const roomId = socket.data.roomId;
    const cleanText = String(text || '').trim().slice(0, 500);
    if (roomId && cleanText) {
      socket.to(roomId).emit('chat-message', cleanText);
    }
  });

  socket.on('typing', (isTyping) => {
    const roomId = socket.data.roomId;
    if (roomId) {
      socket.to(roomId).emit('typing', Boolean(isTyping));
    }
  });

  socket.on('skip', (payload = {}) => {
    const interests = Array.isArray(payload.interests)
      ? payload.interests.map((t) => String(t).trim().toLowerCase()).filter(Boolean)
      : [];
    leaveRoom(socket, true);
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