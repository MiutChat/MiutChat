# Rooms created before hashed room codes

Rooms created before the "hashed room code" change live in Firestore at `rooms/<room code>`. New rooms live at `rooms/r<hash>`. Both kinds keep working.

## How an old room is found

1. **Document id.** `installRoomIds` (in `src/core/db-manager.js`) reads `rooms/<hash>` first. If it is missing, it reads `rooms/<code>` once. If that exists, the room is switched to its plaintext path for everything that follows, including its members and messages.
2. **Remembering it.** The switch is saved in `localStorage` (`miut_legacy_rooms`) as hashed ids only, never room codes, capped at 200 entries. After a reload the room goes straight to the right path with no extra read, and a saved marker does not exist for rooms that were never old.
3. **Reload and resume.** `checkApprovalAndBoot` starts the membership read in parallel with the room read. If the room read reveals an old room that was not already known, the membership read is repeated on the right path, so existing members are not treated as strangers.
4. **Shard lookup.** If the registry has no binding and answers `legacy: true`, `_registryLookup` repeats the lookup once with the plaintext code, and the registry moves the old binding to the hashed id. This needs `REGISTRY_LEGACY=on` on the server. Without it, old rooms are still found by probing the shards (`findRoomAcrossShards`) and are then bound by hash. Typing-time prefetch never sends the plaintext code.

## Privacy trade-off

Reading `rooms/<code>` sends the plaintext code to Firestore, as it did before hashing. It happens only when `rooms/<hash>` does not exist: for old rooms, mistyped codes and rooms that were already deleted. The typing-time prefetch only reads Firestore after the registry has found a binding, so a mistyped code is not probed while typing.

## Background work

Work that is not needed to open a room runs as low-priority background work: the hidden-message sync, the invite-link key derivation, the speculative registry lookup and the shard confirmation call. The invite-link derivation (PBKDF2, 200,000 iterations) is shared between the prewarm and the share button, so it runs once.

## Turning it off

Rooms are ephemeral and old ones expire on their own. Once none are left, set `REGISTRY_LEGACY` to anything other than `on` and remove the fallback read from `installRoomIds`.
