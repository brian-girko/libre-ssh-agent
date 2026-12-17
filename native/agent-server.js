// SSH agent server that runs INSIDE the stock native-client host process.
//
// native-client executes this file in its script VM session (via the stock
// `script` command) and passes these globals: push, connect, close, args, env,
// setTimeout, require. Only documented built-in modules listed by the
// extension are required; timers.setTimeout is used because the VM does not
// expose clearTimeout. No separate helper binary or daemon is involved.
//
// The script owns the SSH_AUTH_SOCK Unix socket, speaks the SSH agent protocol,
// and forwards list/sign requests to the extension by push(). Responses arrive
// through connect() as post-message data.
(function () {
  'use strict';

  const net = require('net');
  const fs = require('fs');
  const path = require('path');
  const Buffer = require('buffer').Buffer;
  const process = require('process');
  const crypto = require('crypto');
  const timers = require('timers');

  const SOURCE = 'ssh-agent';
  const MAX_AGENT_MESSAGE = 256 * 1024;
  const MAX_KEY_BLOB = 16 * 1024;
  const MAX_SIGN_DATA = 64 * 1024;
  const MAX_IDENTITY_COUNT = 100;
  const MAX_COMMENT_BYTES = 256;
  // Outlasts the extension's 120-second destination-picker timeout.
  const LIST_TIMEOUT_MS = 125000;
  const SIGN_TIMEOUT_MS = 65000;
  const ALLOWED_SIGNATURE_ALGORITHMS = new Set([
    'ssh-ed25519',
    'ecdsa-sha2-nistp384',
    'rsa-sha2-256',
    'rsa-sha2-512',
  ]);

  const SSH_AGENT_SUCCESS = 6;
  const SSH_AGENT_FAILURE = 5;
  const SSH_AGENTC_REQUEST_IDENTITIES = 11;
  const SSH_AGENT_IDENTITIES_ANSWER = 12;
  const SSH_AGENTC_SIGN_REQUEST = 13;
  const SSH_AGENT_SIGN_RESPONSE = 14;
  const SSH_AGENTC_EXTENSION = 27;
  const SSH_AGENT_EXTENSION_FAILURE = 28;
  const SSH_AGENT_EXTENSION_RESPONSE = 29;
  const SESSION_BIND = 'session-bind@openssh.com';
  const MAX_SESSION_ID = 128;

  function emit(message) {
    message.source = SOURCE;
    push(message);
  }

  function messageOf(error) {
    return error && error.message ? error.message : String(error);
  }

  let uid = null;
  try {
    uid = typeof process.getuid === 'function' ? process.getuid() : null;
  } catch (error) {
    uid = null;
  }
  if (uid === null) {
    emit({ type: 'fatal', error: 'The native SSH agent requires a Linux or macOS user account.' });
    close();
    return;
  }

  const socketPath = Array.isArray(args) && typeof args[0] === 'string' ? args[0].trim() : '';
  if (!socketPath) {
    fatal('The SSH agent socket path is missing.');
    return;
  }
  if (Buffer.byteLength(socketPath, 'utf8') > 100) {
    fatal('The SSH agent socket path must be at most 100 bytes.');
    return;
  }
  if (socketPath[0] !== '/' || socketPath === '/' || socketPath.endsWith('/') ||
    /[\u0000-\u001f\u007f]/.test(socketPath)) {
    fatal('The SSH agent socket path is not a valid absolute file path.');
    return;
  }
  const socketSegments = socketPath.slice(1).split('/');
  if (socketSegments.some(function (segment) {
    return segment === '' || segment === '.' || segment === '..';
  })) {
    fatal('The SSH agent socket path must not contain empty, . or .. segments.');
    return;
  }
  const socketDir = path.dirname(socketPath);
  let bound = false;
  let server = null;
  let cleanedUp = false;
  const pending = new Map();

  function cleanup() {
    if (cleanedUp) return;
    cleanedUp = true;
    if (bound) {
      try {
        fs.unlinkSync(socketPath);
      } catch (error) {
        // Already gone.
      }
    }
    if (server) {
      try {
        server.close();
      } catch (error) {
        // Process is exiting.
      }
    }
  }

  function fatal(message) {
    emit({ type: 'fatal', error: message });
    close();
  }

  function sleep(ms) {
    return new Promise(function (resolve) { timers.setTimeout(resolve, ms); });
  }

  function ensurePrivateDir() {
    let existed = true;
    try {
      fs.lstatSync(socketDir);
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
      existed = false;
    }
    if (!existed) {
      fs.mkdirSync(socketDir, { recursive: true, mode: 0o700 });
    }
    const stat = fs.lstatSync(socketDir);
    if (stat.isSymbolicLink() || !stat.isDirectory()) {
      throw new Error('Socket directory ' + socketDir + ' is not a real directory.');
    }
    if (typeof stat.uid === 'number' && stat.uid !== uid) {
      throw new Error('Socket directory ' + socketDir + ' is not owned by the current user.');
    }
    if (existed) {
      // Never chmod an existing user directory; require that other users
      // cannot add or replace socket entries in it.
      if ((stat.mode & 0o022) !== 0) {
        throw new Error('Socket directory ' + socketDir + ' must not be writable by group or others.');
      }
    } else {
      fs.chmodSync(socketDir, 0o700);
    }
  }

  function canConnect(path, timeoutMs) {
    return new Promise(function (resolve) {
      let settled = false;
      const socket = net.connect({ path: path });
      const timer = timers.setTimeout(function () { finish(false); }, timeoutMs);
      function finish(result) {
        if (settled) return;
        settled = true;
        timers.clearTimeout(timer);
        socket.destroy();
        resolve(result);
      }
      socket.once('connect', function () { finish(true); });
      socket.once('error', function () { finish(false); });
    });
  }

  // Bind the configured per-profile socket. A path left behind by a killed
  // Chrome is replaced only after a connection probe confirms nobody is
  // listening.
  async function bindSocket() {
    ensurePrivateDir();
    for (let attempt = 0; attempt < 25; attempt++) {
      let stat = null;
      try {
        stat = fs.lstatSync(socketPath);
      } catch (error) {
        if (error.code !== 'ENOENT') throw error;
      }
      if (stat) {
        if (!stat.isSocket()) {
          throw new Error('Socket path ' + socketPath + ' exists and is not a socket.');
        }
        if (typeof stat.uid === 'number' && stat.uid !== uid) {
          throw new Error('Socket path ' + socketPath + ' is not owned by the current user.');
        }
        if (await canConnect(socketPath, 200)) {
          // Another live native-client host is serving the socket. Give it a
          // moment to exit if this is a reconnect race, otherwise back off.
          await sleep(100);
          continue;
        }
        try {
          fs.unlinkSync(socketPath);
        } catch (error) {
          if (error.code !== 'ENOENT') throw error;
        }
      }

      const candidate = net.createServer(onConnection);
      try {
        await new Promise(function (resolve, reject) {
          candidate.once('error', reject);
          candidate.listen(socketPath, function () {
            candidate.removeListener('error', reject);
            resolve();
          });
        });
      } catch (error) {
        try { candidate.close(); } catch (closeError) { /* ignore */ }
        if (error.code === 'EADDRINUSE') {
          await sleep(100);
          continue;
        }
        throw error;
      }
      server = candidate;
      bound = true;
      try {
        fs.chmodSync(socketPath, 0o600);
      } catch (error) {
        cleanup();
        throw error;
      }
      return;
    }
    throw new Error('The SSH agent socket ' + socketPath + ' is already in use by another live instance. Choose a different path in Settings.');
  }

  // --- extension channel ----------------------------------------------------

  function newRequestId() {
    return crypto.randomBytes(16).toString('hex');
  }

  function deliverFromExtension(data) {
    if (!data || typeof data !== 'object') return;
    const entry = pending.get(data.id);
    if (!entry) return;
    entry.resolve(data);
  }

  connect(function (data) {
    try {
      deliverFromExtension(data);
    } catch (error) {
      // Never let a malformed extension message break the agent loop.
    }
  });

  // Sends a request to the extension and waits for a matching response. When a
  // socket is supplied, closing or ending it cancels the wait immediately.
  function requestExtension(message, timeoutMs, socket) {
    return new Promise(function (resolve) {
      const id = newRequestId();
      const entry = { resolve: null };
      let settled = false;
      let timer = null;

      function finish(result) {
        if (settled) return;
        settled = true;
        if (timer) timers.clearTimeout(timer);
        pending.delete(id);
        if (socket) {
          socket.removeListener('end', onClosed);
          socket.removeListener('close', onClosed);
        }
        result.id = id;
        resolve(result);
      }
      function onClosed() {
        finish({ ok: false, reason: 'closed' });
      }
      entry.resolve = function (response) {
        finish({ ok: true, response: response });
      };

      pending.set(id, entry);
      timer = timers.setTimeout(function () {
        finish({ ok: false, reason: 'timeout' });
      }, timeoutMs);

      if (socket) {
        if (socket.destroyed || socket.readableEnded) {
          finish({ ok: false, reason: 'closed' });
          return;
        }
        socket.once('end', onClosed);
        socket.once('close', onClosed);
      }

      const outbound = { source: SOURCE, type: message.type, id: id };
      for (const key in message) {
        if (Object.prototype.hasOwnProperty.call(message, key)) outbound[key] = message[key];
      }
      try {
        push(outbound);
      } catch (error) {
        finish({ ok: false, reason: 'push-failed' });
      }
    });
  }

  // --- SSH wire helpers -----------------------------------------------------

  class SshReader {
    constructor(buffer) {
      this.buffer = buffer;
      this.offset = 0;
    }
    remaining() {
      return this.buffer.length - this.offset;
    }
    readUint32() {
      if (this.remaining() < 4) throw new Error('truncated message');
      const value = this.buffer.readUInt32BE(this.offset);
      this.offset += 4;
      return value;
    }
    readByte() {
      if (this.remaining() < 1) throw new Error('truncated message');
      return this.buffer[this.offset++];
    }
    readString(maxLength) {
      const length = this.readUint32();
      if (length > maxLength || length > this.remaining()) throw new Error('invalid string length');
      const value = this.buffer.subarray(this.offset, this.offset + length);
      this.offset += length;
      return value;
    }
    readRest() {
      const value = this.buffer.subarray(this.offset);
      this.offset = this.buffer.length;
      return value;
    }
  }

  function appendUint32(value) {
    const buffer = Buffer.alloc(4);
    buffer.writeUInt32BE(value >>> 0, 0);
    return buffer;
  }

  function appendString(value) {
    const bytes = Buffer.isBuffer(value) ? value : Buffer.from(String(value), 'utf8');
    return Buffer.concat([appendUint32(bytes.length), bytes]);
  }

  function parseSignRequest(body) {
    const reader = new SshReader(body);
    const keyBlob = reader.readString(MAX_KEY_BLOB);
    if (keyBlob.length === 0) throw new Error('empty key blob');
    const data = reader.readString(MAX_SIGN_DATA);
    if (data.length === 0) throw new Error('empty data');
    const flags = reader.readUint32();
    if (reader.remaining() !== 0) throw new Error('trailing bytes in sign request');
    return { keyBlob: keyBlob, data: data, flags: flags };
  }

  function validSignatureBlob(blob) {
    try {
      const reader = new SshReader(blob);
      const algorithm = reader.readString(64).toString('utf8');
      const signature = reader.readString(16 * 1024);
      if (reader.remaining() !== 0 || signature.length === 0) return false;
      return ALLOWED_SIGNATURE_ALGORITHMS.has(algorithm);
    } catch (error) {
      return false;
    }
  }

  function sanitizeComment(value) {
    const text = typeof value === 'string' ? value : '';
    const clean = text.replace(/[\u0000-\u001f\u007f]/g, '').slice(0, 512);
    const bytes = Buffer.from(clean, 'utf8');
    return bytes.length > MAX_COMMENT_BYTES ? bytes.subarray(0, MAX_COMMENT_BYTES) : bytes;
  }

  function hostFingerprint(blob) {
    return 'SHA256:' + crypto.createHash('sha256').update(blob).digest('base64').replace(/=+$/, '');
  }

  function hostKeyType(blob) {
    try {
      return new SshReader(blob).readString(64).toString('utf8');
    } catch (error) {
      return 'unknown';
    }
  }

  // Handles SSH_AGENTC_EXTENSION. Only session-bind@openssh.com is accepted from
  // a client; it lets the extension learn the destination host key before the
  // identity list is requested.
  function handleExtension(body, socket) {
    let reader;
    let name;
    try {
      reader = new SshReader(body);
      name = reader.readString(128).toString('utf8');
    } catch (error) {
      return Buffer.from([SSH_AGENT_FAILURE]);
    }
    if (name === 'query') {
      // Advertise the only extension this agent implements.
      return Buffer.concat([
        Buffer.from([SSH_AGENT_EXTENSION_RESPONSE]),
        appendString('query'),
        appendString(SESSION_BIND),
      ]);
    }
    if (name !== SESSION_BIND) return Buffer.from([SSH_AGENT_FAILURE]);
    try {
      const hostkey = reader.readString(MAX_KEY_BLOB);
      const sessionId = reader.readString(MAX_SESSION_ID);
      const signature = reader.readString(16 * 1024);
      const forwarding = reader.readByte() !== 0;
      if (reader.remaining() !== 0) throw new Error('trailing bytes in session-bind');
      if (sessionId.length === 0) throw new Error('empty session identifier');
      if (hostkey.length > 0) {
        socket.agentState.host = {
          hostKeyBlob: hostkey.toString('base64'),
          hostFingerprint: hostFingerprint(hostkey),
          hostKeyType: hostKeyType(hostkey),
          sessionId: sessionId.toString('base64'),
          kexSignature: signature.toString('base64'),
          isForwarding: forwarding,
        };
      }
      return Buffer.from([SSH_AGENT_SUCCESS]);
    } catch (error) {
      return Buffer.from([SSH_AGENT_EXTENSION_FAILURE]);
    }
  }

  function buildIdentitiesAnswer(rawKeys) {
    if (!Array.isArray(rawKeys)) return null;
    const entries = [];
    let total = 5;
    for (const key of rawKeys) {
      if (entries.length >= MAX_IDENTITY_COUNT) break;
      if (!key || typeof key.blob !== 'string') continue;
      let blob;
      try {
        blob = Buffer.from(key.blob, 'base64');
      } catch (error) {
        continue;
      }
      if (blob.length === 0 || blob.length > MAX_KEY_BLOB) continue;
      const comment = sanitizeComment(key.comment);
      const entrySize = 8 + blob.length + comment.length;
      if (total + entrySize > MAX_AGENT_MESSAGE) break;
      total += entrySize;
      entries.push({ blob: blob, comment: comment });
    }
    const parts = [Buffer.from([SSH_AGENT_IDENTITIES_ANSWER]), appendUint32(entries.length)];
    for (const entry of entries) {
      parts.push(appendString(entry.blob), appendString(entry.comment));
    }
    return Buffer.concat(parts);
  }

  // --- agent request handling ----------------------------------------------

  function emptyIdentitiesAnswer() {
    return Buffer.from([SSH_AGENT_IDENTITIES_ANSWER, 0, 0, 0, 0]);
  }

  async function handleList(socket) {
    const state = socket.agentState;
    if (!state) return Buffer.from([SSH_AGENT_FAILURE]);
    // A second list request on the same connection reuses the user's choice.
    if (state.selectedKeys !== null) {
      return buildIdentitiesAnswer(state.selectedKeys) || emptyIdentitiesAnswer();
    }
    const result = await requestExtension({
      type: 'list-request',
      connectionId: state.connectionId,
      host: state.host,
    }, LIST_TIMEOUT_MS, socket);

    if (!result.ok) {
      if (result.reason === 'closed') {
        emit({ type: 'selection-cancelled', id: result.id, reason: 'client-disconnected' });
        return null;
      }
      // Timeout or a failed extension round trip: offer nothing and remember
      // the denial for this connection.
      state.selectedKeys = [];
      state.selectedBlobs = new Set();
      emit({ type: 'selection-cancelled', id: result.id, reason: result.reason || 'timeout' });
      return emptyIdentitiesAnswer();
    }

    const response = result.response;
    if (!response || response.type !== 'identities' || !Array.isArray(response.keys)) {
      state.selectedKeys = [];
      state.selectedBlobs = new Set();
      return emptyIdentitiesAnswer();
    }

    const selectedBlobs = new Set();
    for (const key of response.keys) {
      if (!key || typeof key.blob !== 'string') continue;
      try {
        selectedBlobs.add(Buffer.from(key.blob, 'base64').toString('base64'));
      } catch (error) {
        // Ignore malformed entries; buildIdentitiesAnswer will skip them too.
      }
    }
    state.selectedKeys = response.keys;
    state.selectedBlobs = selectedBlobs;
    return buildIdentitiesAnswer(response.keys) || emptyIdentitiesAnswer();
  }

  async function handleSign(body, socket) {
    let parsed;
    try {
      parsed = parseSignRequest(body);
    } catch (error) {
      return Buffer.from([SSH_AGENT_FAILURE]);
    }
    const state = socket.agentState;
    if (!state) return Buffer.from([SSH_AGENT_FAILURE]);
    const keyBlob = parsed.keyBlob.toString('base64');
    // The user chose which keys to advertise on this connection. A client that
    // asks to sign with any other key is refused without a prompt.
    if (state.selectedBlobs !== null && !state.selectedBlobs.has(keyBlob)) {
      return Buffer.from([SSH_AGENT_FAILURE]);
    }

    const result = await requestExtension({
      type: 'sign-request',
      connectionId: state.connectionId,
      host: state.host,
      keyBlob: keyBlob,
      data: parsed.data.toString('base64'),
      flags: parsed.flags,
      expiresAt: Date.now() + 60000,
    }, SIGN_TIMEOUT_MS, socket);

    if (!result.ok) {
      if (result.reason === 'closed') {
        // The SSH client went away while the user was deciding.
        emit({ type: 'cancelled', id: result.id, reason: 'client-disconnected' });
      } else if (result.reason === 'timeout') {
        emit({ type: 'cancelled', id: result.id, reason: 'timeout' });
      }
      return Buffer.from([SSH_AGENT_FAILURE]);
    }
    const response = result.response;
    if (!response || response.type !== 'sign-response' || response.ok !== true || typeof response.signature !== 'string') {
      return Buffer.from([SSH_AGENT_FAILURE]);
    }
    let signature;
    try {
      signature = Buffer.from(response.signature, 'base64');
    } catch (error) {
      return Buffer.from([SSH_AGENT_FAILURE]);
    }
    if (signature.length === 0 || signature.length > 16 * 1024 || !validSignatureBlob(signature)) {
      return Buffer.from([SSH_AGENT_FAILURE]);
    }
    return Buffer.concat([Buffer.from([SSH_AGENT_SIGN_RESPONSE]), appendString(signature)]);
  }

  async function handleAgentMessage(payload, socket) {
    if (socket.destroyed || socket.readableEnded) return null;
    if (payload.length === 0) return Buffer.from([SSH_AGENT_FAILURE]);
    switch (payload[0]) {
      case SSH_AGENTC_REQUEST_IDENTITIES:
        return handleList(socket);
      case SSH_AGENTC_SIGN_REQUEST:
        return handleSign(payload.subarray(1), socket);
      case SSH_AGENTC_EXTENSION:
        return handleExtension(payload.subarray(1), socket);
      default:
        // Key management is never accepted from an SSH client. Keys can only
        // be managed in the extension UI.
        return Buffer.from([SSH_AGENT_FAILURE]);
    }
  }

  function sendFrame(socket, payload) {
    if (socket.destroyed || !socket.writable) return;
    const header = Buffer.alloc(4);
    header.writeUInt32BE(payload.length, 0);
    try {
      socket.write(Buffer.concat([header, payload]));
    } catch (error) {
      try { socket.destroy(); } catch (destroyError) { /* ignore */ }
    }
  }

  function onConnection(socket) {
    let buffer = Buffer.alloc(0);
    let queue = Promise.resolve();
    socket.agentState = {
      connectionId: crypto.randomBytes(8).toString('hex'),
      host: null,
      selectedKeys: null,
      selectedBlobs: null,
    };

    socket.on('error', function () {
      // Broken pipe / reset: nothing to clean up per connection.
    });
    socket.on('close', function () {
      try {
        emit({ type: 'connection-closed', connectionId: socket.agentState.connectionId });
      } catch (error) {
        // The native host is going away.
      }
    });
    socket.on('data', function (chunk) {
      try {
        if (buffer.length + chunk.length > MAX_AGENT_MESSAGE * 2 + 4) {
          socket.destroy();
          return;
        }
        buffer = Buffer.concat([buffer, chunk]);
        while (buffer.length >= 4) {
          const length = buffer.readUInt32BE(0);
          if (length === 0 || length > MAX_AGENT_MESSAGE) {
            socket.destroy();
            return;
          }
          if (buffer.length < 4 + length) break;
          const payload = buffer.subarray(4, 4 + length);
          buffer = buffer.subarray(4 + length);
          // Preserve request order on each connection, just like ssh-agent.
          queue = queue
            .then(function () { return handleAgentMessage(payload, socket); })
            .then(function (response) {
              if (response) sendFrame(socket, response);
            })
            .catch(function () {
              try { socket.destroy(); } catch (error) { /* ignore */ }
            });
        }
      } catch (error) {
        try { socket.destroy(); } catch (destroyError) { /* ignore */ }
      }
    });
  }

  // --- lifecycle ------------------------------------------------------------

  process.on('exit', cleanup);
  ['SIGINT', 'SIGTERM', 'SIGHUP'].forEach(function (signal) {
    process.on(signal, function () {
      cleanup();
      process.exit(0);
    });
  });
  process.on('uncaughtExceptionMonitor', function (error) {
    cleanup();
    try {
      emit({ type: 'fatal', error: 'The native SSH agent crashed: ' + messageOf(error) });
    } catch (emitError) {
      // Process is going away.
    }
  });

  (async function start() {
    try {
      await bindSocket();
      emit({ type: 'ready', socketPath: socketPath, pid: process.pid });
    } catch (error) {
      cleanup();
      fatal(messageOf(error));
    }
  })();
})();
