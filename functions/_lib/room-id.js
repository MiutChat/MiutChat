/**
 * MIUT — /functions/_lib/room-id.js
 * The ONLY shape of room identifier the server accepts, stores or logs.
 *
 * The client never sends a room code to the server: it sends the document id it derives from it,
 * 'r' + base64url(SHA-256('miut-room-doc-v1\0' + code))  (see roomHashId in src/core/db-manager.js).
 * That is 'r' followed by 43 URL-safe base64 characters. A plaintext code is rejected here, so no endpoint can be made
 * to write one into Firestore or KV, and a code typed by a person can never end up in a log, a key or a push payload.
 */
export const ROOM_ID_RE = /^r[A-Za-z0-9_-]{43}$/;
export const isRoomId = v => typeof v === 'string' && ROOM_ID_RE.test(v);
