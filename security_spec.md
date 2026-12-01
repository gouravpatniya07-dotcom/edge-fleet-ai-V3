# EdgeFleet AI — Firestore Security Specification

## 1. Data Invariants
1. **Default Deny**: Every undefined collection path is denied read and write access (`match /{document=**} { allow read, write: if false; }`).
2. **Verified Identity**: All write operations require an authenticated Firebase user with `request.auth.token.email_verified == true`.
3. **PII Isolation**: `/users/{userId}` stores email and operator metadata; only the exact owner (`request.auth.uid == userId`) can `get`, `create`, `update`, or `delete`. Listing `/users` is forbidden.
4. **No Privilege Escalation**: On `/users/{userId}` creation, `role` must be `'operator'`. Users cannot alter `role`, `userId`, or `createdAt` during updates.
5. **Strict Ownership & Query Enforcement**: `/layouts/{layoutId}`, `/missions/{missionId}`, and `/devices/{deviceId}` restrict `get`, `list`, `update`, and `delete` strictly to `resource.data.userId == request.auth.uid`.
6. **Temporal Integrity**: All `createdAt` fields must equal `request.time` on create and remain immutable on update. All `updatedAt` fields must equal `request.time` on create and update.
7. **Terminal State Locking**: Once a `/missions/{missionId}` document reaches `status == 'completed'`, subsequent client updates are denied.
8. **Bounded Inputs & Path Hardening**: All document IDs match `^[a-zA-Z0-9_\-]+$` (`<= 128` chars), all strings enforce explicit `.size()` limits, and `obstacles` is bounded to `<= 50` numeric entries.

## 2. The "Dirty Dozen" Adversarial Payloads
1. **P1 (Unauthenticated Read/Write)**: Read `/users/uid_1` with `auth = null` -> `PERMISSION_DENIED`.
2. **P2 (Unverified Email Write)**: Create `/users/uid_1` with `email_verified = false` -> `PERMISSION_DENIED`.
3. **P3 (Cross-User PII Leak)**: Authenticated `uid_2` attempts `get` on `/users/uid_1` -> `PERMISSION_DENIED`.
4. **P4 (Self-Assigned Role Escalation on Create)**: `uid_1` creates `/users/uid_1` with `role: "engineer"` -> `PERMISSION_DENIED`.
5. **P5 (Shadow Field Injection)**: `uid_1` creates `/users/uid_1` with extra ghost field `isAdmin: true` -> `PERMISSION_DENIED`.
6. **P6 (Role Escalation on Update)**: `uid_1` updates `/users/uid_1` changing `role` from `"operator"` to `"lead"` -> `PERMISSION_DENIED`.
7. **P7 (ID Poisoning)**: `uid_1` creates `/layouts/invalid$id!with/junk` -> `PERMISSION_DENIED`.
8. **P8 (Cross-Owner Spoofing)**: `uid_1` creates `/layouts/lay_1` with `userId: "uid_2"` -> `PERMISSION_DENIED`.
9. **P9 (Unbounded Array DoW)**: `uid_1` creates `/layouts/lay_2` with 51 items in `obstacles` -> `PERMISSION_DENIED`.
10. **P10 (Array Element Type Poisoning)**: `uid_1` creates `/layouts/lay_3` with `obstacles: ["not-a-number"]` -> `PERMISSION_DENIED`.
11. **P11 (Client-Spoofed Timestamp)**: `uid_1` creates `/missions/mis_1` with `createdAt: "2020-01-01T00:00:00Z"` instead of `request.time` -> `PERMISSION_DENIED`.
12. **P12 (Terminal State Tampering)**: `uid_1` updates `/missions/mis_done` (whose existing `status` is `'completed'`) back to `'in_transit'` -> `PERMISSION_DENIED`.
