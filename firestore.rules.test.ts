/**
 * Firestore Security Rules — Dirty Dozen Verification Suite
 * Covers the 12 adversarial payloads specified in security_spec.md.
 * Run against the Firebase Emulator Suite (`@firebase/rules-unit-testing`).
 */

export interface DirtyDozenCase {
  id: string;
  title: string;
  collection: string;
  operation: 'get' | 'list' | 'create' | 'update' | 'delete';
  auth: { uid: string; email?: string; email_verified?: boolean } | null;
  docId: string;
  existingData?: Record<string, unknown>;
  payload?: Record<string, unknown>;
  expected: 'PERMISSION_DENIED';
}

export const DIRTY_DOZEN_TESTS: DirtyDozenCase[] = [
  {
    id: 'P1',
    title: 'Unauthenticated read of user profile',
    collection: 'users',
    operation: 'get',
    auth: null,
    docId: 'uid_1',
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 'P2',
    title: 'Unverified email user profile write',
    collection: 'users',
    operation: 'create',
    auth: { uid: 'uid_1', email: 'unverified@example.com', email_verified: false },
    docId: 'uid_1',
    payload: {
      userId: 'uid_1',
      email: 'unverified@example.com',
      displayName: 'Unverified User',
      role: 'operator',
      platform: 'android',
      createdAt: 'SERVER_TIME',
      updatedAt: 'SERVER_TIME',
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 'P3',
    title: 'Cross-user PII read on /users/{userId}',
    collection: 'users',
    operation: 'get',
    auth: { uid: 'uid_2', email: 'other@example.com', email_verified: true },
    docId: 'uid_1',
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 'P4',
    title: 'Self-assigned privileged role on create',
    collection: 'users',
    operation: 'create',
    auth: { uid: 'uid_1', email: 'op@example.com', email_verified: true },
    docId: 'uid_1',
    payload: {
      userId: 'uid_1',
      email: 'op@example.com',
      displayName: 'Escalator',
      role: 'engineer',
      platform: 'web',
      createdAt: 'SERVER_TIME',
      updatedAt: 'SERVER_TIME',
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 'P5',
    title: 'Shadow field injection on /users/{userId}',
    collection: 'users',
    operation: 'create',
    auth: { uid: 'uid_1', email: 'op@example.com', email_verified: true },
    docId: 'uid_1',
    payload: {
      userId: 'uid_1',
      email: 'op@example.com',
      displayName: 'Shadow',
      role: 'operator',
      platform: 'web',
      isAdmin: true,
      createdAt: 'SERVER_TIME',
      updatedAt: 'SERVER_TIME',
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 'P6',
    title: 'Role escalation on user profile update',
    collection: 'users',
    operation: 'update',
    auth: { uid: 'uid_1', email: 'op@example.com', email_verified: true },
    docId: 'uid_1',
    existingData: {
      userId: 'uid_1',
      email: 'op@example.com',
      displayName: 'Operator',
      role: 'operator',
      platform: 'web',
    },
    payload: { role: 'lead', updatedAt: 'SERVER_TIME' },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 'P7',
    title: 'Document ID poisoning with invalid characters',
    collection: 'layouts',
    operation: 'create',
    auth: { uid: 'uid_1', email: 'op@example.com', email_verified: true },
    docId: 'bad$id!payload',
    payload: {
      id: 'bad$id!payload',
      name: 'Poison',
      userId: 'uid_1',
      obstacles: [1, 2],
      createdAt: 'SERVER_TIME',
      updatedAt: 'SERVER_TIME',
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 'P8',
    title: 'Cross-owner userId spoofing on layout create',
    collection: 'layouts',
    operation: 'create',
    auth: { uid: 'uid_1', email: 'op@example.com', email_verified: true },
    docId: 'layout_spoof_1',
    payload: {
      id: 'layout_spoof_1',
      name: 'Spoofed Layout',
      userId: 'uid_2',
      obstacles: [1],
      createdAt: 'SERVER_TIME',
      updatedAt: 'SERVER_TIME',
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 'P9',
    title: 'Unbounded obstacles array (> 50 elements)',
    collection: 'layouts',
    operation: 'create',
    auth: { uid: 'uid_1', email: 'op@example.com', email_verified: true },
    docId: 'layout_big_1',
    payload: {
      id: 'layout_big_1',
      name: 'Oversized Obstacles',
      userId: 'uid_1',
      obstacles: Array.from({ length: 51 }, (_, i) => i),
      createdAt: 'SERVER_TIME',
      updatedAt: 'SERVER_TIME',
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 'P10',
    title: 'Type poisoning inside obstacles array',
    collection: 'layouts',
    operation: 'create',
    auth: { uid: 'uid_1', email: 'op@example.com', email_verified: true },
    docId: 'layout_badtype_1',
    payload: {
      id: 'layout_badtype_1',
      name: 'Bad Obstacle Type',
      userId: 'uid_1',
      obstacles: ['malicious-string'],
      createdAt: 'SERVER_TIME',
      updatedAt: 'SERVER_TIME',
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 'P11',
    title: 'Client-forged createdAt timestamp on mission create',
    collection: 'missions',
    operation: 'create',
    auth: { uid: 'uid_1', email: 'op@example.com', email_verified: true },
    docId: 'mis_forged_1',
    payload: {
      id: 'mis_forged_1',
      userId: 'uid_1',
      amrId: 'AMR-01',
      taskType: 'payload_delivery',
      status: 'dispatched',
      createdAt: '2020-01-01T00:00:00Z',
      updatedAt: '2020-01-01T00:00:00Z',
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 'P12',
    title: 'Terminal state tampering on completed mission',
    collection: 'missions',
    operation: 'update',
    auth: { uid: 'uid_1', email: 'op@example.com', email_verified: true },
    docId: 'mis_done_1',
    existingData: {
      id: 'mis_done_1',
      userId: 'uid_1',
      amrId: 'AMR-01',
      taskType: 'payload_delivery',
      status: 'completed',
    },
    payload: { status: 'in_transit', updatedAt: 'SERVER_TIME' },
    expected: 'PERMISSION_DENIED',
  },
];
