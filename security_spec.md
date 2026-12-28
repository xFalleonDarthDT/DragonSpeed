# Security Specification: Leaderboard Collection

## 1. Data Invariants
- Every document at `/leaderboard/{userId}` belongs strictly to the authenticated user whose `request.auth.uid == userId`.
- `uid` in document data must equal `userId` and `request.auth.uid`, and match `^[a-zA-Z0-9_\-]+$`.
- `nickname` must be a non-empty string between 2 and 20 characters (no PII such as emails stored in public leaderboard).
- `bestDistance` must be an `int` or `float` (`number`) in `[0, 5000000]` and may never decrease on updates (`incoming().bestDistance >= existing().bestDistance`).
- `dragonId` must be one of the 9 valid dragon IDs (`size <= 32`, `^[a-zA-Z0-9_\-]+$`) and `dragonName` must be `2..40` characters.
- `updatedAt` must always equal `request.time` (server timestamp).
- No shadow/extra fields permitted (`hasAll` + `hasOnly` on create, `affectedKeys().hasOnly(...)` on update).

## 2. Dirty Dozen Adversarial Payloads (Must Return PERMISSION_DENIED)
1. Unauthenticated `create` to `/leaderboard/user123`.
2. Authenticated `userA` attempting `create` at `/leaderboard/userB` (UID spoofing).
3. `create` with mismatched `uid` field (`userId != incoming().uid`).
4. `create` with extra shadow field `{ ..., isAdmin: true }`.
5. `create` with missing `dragonId` or `nickname`.
6. `create` with `nickname` length 1 or 50 (out of `2..20` bounds).
7. `create` with `bestDistance: -50` or `bestDistance: 999999999` or string `"100"`.
8. `create` with client-forged `updatedAt` timestamp instead of `request.time`.
9. `update` by `userA` attempting to overwrite `userB`'s document.
10. `update` attempting to lower `bestDistance` (`incoming().bestDistance < existing().bestDistance`).
11. `update` attempting to mutate immutable `uid`.
12. `create` or `get` with invalid oversized document ID (`userId` > 128 chars or invalid characters).
