import { initializeApp } from "firebase/app";
import {
  getAuth,
  GoogleAuthProvider,
  signInWithPopup,
  signOut as firebaseSignOut,
  onAuthStateChanged,
  User,
} from "firebase/auth";
import {
  getFirestore,
  doc,
  getDocFromServer,
  setDoc,
  updateDoc,
  deleteDoc,
  runTransaction,
  collection,
  query,
  where,
  getDocs,
  serverTimestamp,
  Timestamp,
} from "firebase/firestore";
import firebaseConfig from "../../firebase-applet-config.json";
import { apiUrl } from "./backend-config";

export const app = initializeApp(firebaseConfig);
export const auth = getAuth(app);
export const db = getFirestore(app, firebaseConfig.firestoreDatabaseId);
export const FIREBASE_PROJECT_INFO = {
  projectId: firebaseConfig.projectId,
  firestoreDatabaseId: firebaseConfig.firestoreDatabaseId,
  authDomain: firebaseConfig.authDomain,
  oAuthClientId: firebaseConfig.oAuthClientId,
};

const googleProvider = new GoogleAuthProvider();
googleProvider.setCustomParameters({ prompt: "select_account" });

export enum OperationType {
  CREATE = "create",
  UPDATE = "update",
  DELETE = "delete",
  LIST = "list",
  GET = "get",
  WRITE = "write",
}

export interface FirestoreErrorInfo {
  error: string;
  operationType: OperationType;
  path: string | null;
  authInfo: {
    userId?: string | null;
    email?: string | null;
    emailVerified?: boolean | null;
    isAnonymous?: boolean | null;
    tenantId?: string | null;
    providerInfo?: {
      providerId?: string | null;
      email?: string | null;
    }[];
  };
}

export function handleFirestoreError(
  error: unknown,
  operationType: OperationType,
  path: string | null
): never {
  const errInfo: FirestoreErrorInfo = {
    error: error instanceof Error ? error.message : String(error),
    authInfo: {
      userId: auth.currentUser?.uid ?? null,
      email: auth.currentUser?.email ?? null,
      emailVerified: auth.currentUser?.emailVerified ?? null,
      isAnonymous: auth.currentUser?.isAnonymous ?? null,
      tenantId: auth.currentUser?.tenantId ?? null,
      providerInfo:
        auth.currentUser?.providerData?.map((provider) => ({
          providerId: provider.providerId,
          email: provider.email,
        })) || [],
    },
    operationType,
    path,
  };
  console.error("Firestore Error: ", JSON.stringify(errInfo));
  throw new Error(JSON.stringify(errInfo));
}

export function formatFirestoreDate(value: unknown): string {
  if (!value) return new Date().toISOString();
  if (value instanceof Timestamp) return value.toDate().toISOString();
  if (typeof value === "object" && value !== null && typeof (value as any).toDate === "function") {
    return (value as any).toDate().toISOString();
  }
  return String(value);
}

// Connection validation on boot
export async function testFirestoreConnection(): Promise<boolean> {
  try {
    await getDocFromServer(doc(db, "test", "connection"));
    return true;
  } catch (error: unknown) {
    if (error instanceof Error && error.message.includes("the client is offline")) {
      console.error("Please check your Firebase configuration.");
      return false;
    }
    const code = (error as any)?.code || "";
    if (code === "permission-denied") {
      // Expected on default-deny test path: proves Firestore server is reachable
      return true;
    }
    console.warn("Firestore connection check warning:", error);
    return false;
  }
}

export type ClientPlatform = "web" | "android" | "mobile-web";

export interface UserProfileRecord {
  userId: string;
  email: string;
  displayName: string;
  photoURL?: string;
  role: "operator" | "lead" | "engineer";
  platform: ClientPlatform;
  deviceName?: string;
  createdAt: string;
  updatedAt: string;
}

function getDefaultDeviceLabel(platform: ClientPlatform): string {
  if (typeof navigator === "undefined") return platform === "android" ? "Android APK" : "Web Client";
  const ua = navigator.userAgent || "";
  if (/Android/i.test(ua)) return "Android Device";
  if (/iPhone|iPad/i.test(ua)) return "iOS Device";
  if (/Windows/i.test(ua)) return "Windows Browser";
  if (/Mac/i.test(ua)) return "macOS Browser";
  return platform === "mobile-web" ? "Mobile Browser" : "Web Browser";
}

const inFlightProfileSyncs = new Map<string, Promise<UserProfileRecord | null>>();
const inFlightSessionSyncs = new Map<string, Promise<BackendAuthStatus | null>>();

export async function syncUserProfile(
  user: User,
  platform: ClientPlatform = "web"
): Promise<UserProfileRecord | null> {
  if (!user?.uid) return null;

  const existingPromise = inFlightProfileSyncs.get(user.uid);
  if (existingPromise) {
    return existingPromise;
  }

  const syncPromise = (async (): Promise<UserProfileRecord | null> => {
    const userPath = `users/${user.uid}`;
    const userDocRef = doc(db, "users", user.uid);

    const safeEmail = (user.email || `${user.uid}@operator.local`).trim().slice(0, 256);
    const safeDisplayName = (user.displayName || safeEmail.split("@")[0] || "Warehouse Operator")
      .trim()
      .slice(0, 100);
    const safePhoto = (user.photoURL || "").trim().slice(0, 512);
    const safeDevice = getDefaultDeviceLabel(platform).slice(0, 100);

    let opType: OperationType = OperationType.WRITE;

    try {
      return await runTransaction(db, async (tx) => {
        opType = OperationType.GET;
        const existingSnap = await tx.get(userDocRef);

        if (!existingSnap.exists()) {
          opType = OperationType.CREATE;
          const newProfile: Record<string, unknown> = {
            userId: user.uid,
            email: safeEmail,
            displayName: safeDisplayName,
            role: "operator",
            platform,
            deviceName: safeDevice,
            createdAt: serverTimestamp(),
            updatedAt: serverTimestamp(),
          };
          if (safePhoto) {
            newProfile.photoURL = safePhoto;
          }
          tx.set(userDocRef, newProfile);

          return {
            userId: user.uid,
            email: safeEmail,
            displayName: safeDisplayName,
            photoURL: safePhoto || undefined,
            role: "operator" as const,
            platform,
            deviceName: safeDevice,
            createdAt: new Date().toISOString(),
            updatedAt: new Date().toISOString(),
          };
        }

        opType = OperationType.UPDATE;
        const updatePayload: Record<string, unknown> = {
          email: safeEmail,
          displayName: safeDisplayName,
          platform,
          deviceName: safeDevice,
          updatedAt: serverTimestamp(),
        };
        if (safePhoto) {
          updatePayload.photoURL = safePhoto;
        }
        tx.update(userDocRef, updatePayload);

        const data = existingSnap.data();
        return {
          userId: user.uid,
          email: safeEmail,
          displayName: safeDisplayName,
          photoURL: safePhoto || data.photoURL,
          role: data.role || "operator",
          platform,
          deviceName: safeDevice,
          createdAt: formatFirestoreDate(data.createdAt),
          updatedAt: new Date().toISOString(),
        };
      });
    } catch (err) {
      handleFirestoreError(err, opType, userPath);
    }
  })();

  inFlightProfileSyncs.set(user.uid, syncPromise);
  try {
    return await syncPromise;
  } finally {
    inFlightProfileSyncs.delete(user.uid);
  }
}

export async function getAuthIdToken(forceRefresh = false): Promise<string | null> {
  const currentUser = auth.currentUser;
  if (!currentUser) return null;
  return currentUser.getIdToken(forceRefresh);
}

export async function getAuthHeaders(): Promise<Record<string, string>> {
  const token = await getAuthIdToken();
  if (!token) return {};
  return { Authorization: `Bearer ${token}` };
}

export interface BackendAuthStatus {
  ok: boolean;
  authenticated: boolean;
  user: {
    uid: string;
    email: string;
    emailVerified: boolean;
    name: string;
    picture: string;
  };
  firebase: {
    projectId: string | null;
    firestoreDatabaseId: string;
  };
  activeSessions: Array<{
    sessionId: string;
    platform: ClientPlatform;
    deviceName: string;
    appVersion: string;
    lastSeenAt: string;
  }>;
}

export async function syncBackendSession(
  platform: ClientPlatform = "web",
  appVersion = "1.0.0"
): Promise<BackendAuthStatus | null> {
  const uid = auth.currentUser?.uid;
  if (!uid) return null;

  const key = `${uid}:${platform}`;
  const existing = inFlightSessionSyncs.get(key);
  if (existing) return existing;

  const promise = (async () => {
    const token = await getAuthIdToken();
    if (!token) return null;

    const deviceName = getDefaultDeviceLabel(platform);
    const res = await fetch(apiUrl("/api/auth/session"), {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${token}`,
        "X-Client-Platform": platform,
      },
      body: JSON.stringify({
        platform,
        deviceName,
        appVersion,
      }),
    });

    if (!res.ok) {
      const errData = await res.json().catch(() => ({}));
      throw new Error(errData.error || `Backend session sync failed (HTTP ${res.status})`);
    }

    return fetchBackendAuthMe();
  })();

  inFlightSessionSyncs.set(key, promise);
  try {
    return await promise;
  } finally {
    inFlightSessionSyncs.delete(key);
  }
}

export async function fetchBackendAuthMe(): Promise<BackendAuthStatus | null> {
  const token = await getAuthIdToken();
  if (!token) return null;

  const res = await fetch(apiUrl("/api/auth/me"), {
    headers: {
      Authorization: `Bearer ${token}`,
    },
  });

  if (!res.ok) {
    const errData = await res.json().catch(() => ({}));
    throw new Error(errData.error || `Backend auth check failed (HTTP ${res.status})`);
  }

  return (await res.json()) as BackendAuthStatus;
}

export async function fetchMobileBackendConfig(): Promise<any> {
  const res = await fetch(apiUrl("/api/mobile/config"));
  if (!res.ok) {
    throw new Error(`Failed to load mobile config (HTTP ${res.status})`);
  }
  return res.json();
}

export async function loginWithGoogle(platform: ClientPlatform = "web"): Promise<User> {
  const result = await signInWithPopup(auth, googleProvider);
  const user = result.user;

  try {
    await syncUserProfile(user, platform);
  } catch (err) {
    console.warn("User profile sync warning:", err);
  }

  try {
    await syncBackendSession(platform);
  } catch (err) {
    console.warn("Backend session registration warning:", err);
  }

  return user;
}

export async function logoutUser(): Promise<void> {
  await firebaseSignOut(auth);
}

export { onAuthStateChanged };

// --- Saved Warehouse Layouts (/layouts/{layoutId}) ---

export interface SavedLayout {
  id: string;
  name: string;
  userId: string;
  obstacles: number[];
  description?: string;
  createdAt: string;
  updatedAt?: string;
}

function sanitizeObstacles(obstacles: number[]): number[] {
  return (Array.isArray(obstacles) ? obstacles : [])
    .map((n) => Number(n))
    .filter((n) => Number.isFinite(n))
    .slice(0, 50);
}

export async function saveWarehouseLayout(
  name: string,
  obstacles: number[],
  description = ""
): Promise<SavedLayout> {
  const currentUser = auth.currentUser;
  if (!currentUser) {
    throw new Error("Must be signed in to save custom warehouse floorplans.");
  }

  const layoutId = "layout_" + Date.now() + "_" + Math.random().toString(36).substring(2, 7);
  const safeName = (name.trim() || "Custom Layout " + new Date().toLocaleTimeString()).slice(0, 100);
  const safeDesc = (description.trim() || "Warehouse sector snapshot").slice(0, 250);
  const safeObstacles = sanitizeObstacles(obstacles);

  const layoutPayload = {
    id: layoutId,
    name: safeName,
    userId: currentUser.uid,
    obstacles: safeObstacles,
    description: safeDesc,
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp(),
  };

  try {
    await setDoc(doc(db, "layouts", layoutId), layoutPayload);
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, `layouts/${layoutId}`);
  }

  return {
    id: layoutId,
    name: safeName,
    userId: currentUser.uid,
    obstacles: safeObstacles,
    description: safeDesc,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  };
}

export async function getSavedLayouts(): Promise<SavedLayout[]> {
  const currentUser = auth.currentUser;
  if (!currentUser) return [];

  try {
    const q = query(collection(db, "layouts"), where("userId", "==", currentUser.uid));
    const snapshot = await getDocs(q);
    const layouts: SavedLayout[] = [];
    snapshot.forEach((docSnap) => {
      const d = docSnap.data();
      layouts.push({
        id: d.id || docSnap.id,
        name: d.name || "Untitled Layout",
        userId: d.userId,
        obstacles: Array.isArray(d.obstacles) ? d.obstacles : [],
        description: d.description || "",
        createdAt: formatFirestoreDate(d.createdAt),
        updatedAt: formatFirestoreDate(d.updatedAt),
      });
    });
    return layouts.sort((a, b) => (b.createdAt || "").localeCompare(a.createdAt || ""));
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, "layouts");
  }
}

export async function deleteWarehouseLayout(layoutId: string): Promise<void> {
  const currentUser = auth.currentUser;
  if (!currentUser) throw new Error("Authentication required.");

  try {
    await deleteDoc(doc(db, "layouts", layoutId));
  } catch (err) {
    handleFirestoreError(err, OperationType.DELETE, `layouts/${layoutId}`);
  }
}

export async function updateWarehouseLayout(
  layoutId: string,
  updates: Partial<Pick<SavedLayout, "name" | "obstacles" | "description">>
): Promise<void> {
  const currentUser = auth.currentUser;
  if (!currentUser) throw new Error("Authentication required.");

  const safeUpdate: Record<string, unknown> = {
    updatedAt: serverTimestamp(),
  };
  if (typeof updates.name === "string" && updates.name.trim()) {
    safeUpdate.name = updates.name.trim().slice(0, 100);
  }
  if (Array.isArray(updates.obstacles)) {
    safeUpdate.obstacles = sanitizeObstacles(updates.obstacles);
  }
  if (typeof updates.description === "string") {
    safeUpdate.description = updates.description.trim().slice(0, 250);
  }

  try {
    await updateDoc(doc(db, "layouts", layoutId), safeUpdate);
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, `layouts/${layoutId}`);
  }
}

// --- Fleet Missions (/missions/{missionId}) ---

export interface FleetMissionRecord {
  id: string;
  userId: string;
  amrId: string;
  taskType: string;
  startNode?: string;
  destNode?: string;
  priority?: number;
  note?: string;
  source?: "web" | "android" | "mobile-web" | "mobile+ble";
  status: "dispatched" | "in_transit" | "completed" | "halted";
  createdAt: string;
  updatedAt?: string;
}

export async function logFleetMission(
  amrId: string,
  taskType: string,
  startNode: string,
  destNode: string,
  status: "dispatched" | "in_transit" | "completed" | "halted" = "dispatched",
  options?: {
    priority?: number;
    note?: string;
    source?: "web" | "android" | "mobile-web" | "mobile+ble";
  }
): Promise<FleetMissionRecord | null> {
  const currentUser = auth.currentUser;
  if (!currentUser) return null;

  const missionId = "mis_" + Date.now() + "_" + Math.random().toString(36).substring(2, 7);
  const safeAmrId = (amrId || "AUTO").trim().slice(0, 32);
  const safeTaskType = (taskType || "payload_delivery").trim().slice(0, 50);
  const safeStart = (startNode || "Bay").trim().slice(0, 50);
  const safeDest = (destNode || "Dock").trim().slice(0, 50);
  const safePriority = Math.max(1, Math.min(5, Math.round(Number(options?.priority ?? 3))));
  const safeNote = (options?.note || "").trim().slice(0, 120);
  const safeSource = options?.source || "web";

  const payload: Record<string, unknown> = {
    id: missionId,
    userId: currentUser.uid,
    amrId: safeAmrId,
    taskType: safeTaskType,
    startNode: safeStart,
    destNode: safeDest,
    priority: safePriority,
    source: safeSource,
    status,
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp(),
  };
  if (safeNote) {
    payload.note = safeNote;
  }

  try {
    await setDoc(doc(db, "missions", missionId), payload);
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, `missions/${missionId}`);
  }

  return {
    id: missionId,
    userId: currentUser.uid,
    amrId: safeAmrId,
    taskType: safeTaskType,
    startNode: safeStart,
    destNode: safeDest,
    priority: safePriority,
    note: safeNote || undefined,
    source: safeSource,
    status,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  };
}

export async function getRecentFleetMissions(): Promise<FleetMissionRecord[]> {
  const currentUser = auth.currentUser;
  if (!currentUser) return [];

  try {
    const q = query(collection(db, "missions"), where("userId", "==", currentUser.uid));
    const snapshot = await getDocs(q);
    const missions: FleetMissionRecord[] = [];
    snapshot.forEach((docSnap) => {
      const d = docSnap.data();
      missions.push({
        id: d.id || docSnap.id,
        userId: d.userId,
        amrId: d.amrId || "AMR",
        taskType: d.taskType || "delivery",
        startNode: d.startNode,
        destNode: d.destNode,
        priority: d.priority,
        note: d.note,
        source: d.source,
        status: d.status || "dispatched",
        createdAt: formatFirestoreDate(d.createdAt),
        updatedAt: formatFirestoreDate(d.updatedAt),
      });
    });
    return missions.sort((a, b) => (b.createdAt || "").localeCompare(a.createdAt || "")).slice(0, 25);
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, "missions");
  }
}

// --- Paired Devices (/devices/{deviceId}) ---

export interface PairedDeviceRecord {
  id: string;
  userId: string;
  name: string;
  transport: "android-apk" | "wifi" | "bluetooth-ble" | "bluetooth-serial" | "windows-bt";
  endpoint: string;
  createdAt: string;
  updatedAt?: string;
}

export async function savePairedDevice(
  name: string,
  transport: PairedDeviceRecord["transport"],
  endpoint: string
): Promise<PairedDeviceRecord> {
  const currentUser = auth.currentUser;
  if (!currentUser) throw new Error("Must be signed in to save paired devices.");

  const deviceId = "dev_" + Date.now() + "_" + Math.random().toString(36).substring(2, 7);
  const safeName = (name.trim() || "Paired Device").slice(0, 100);
  const safeEndpoint = (endpoint.trim() || transport).slice(0, 200);

  try {
    await setDoc(doc(db, "devices", deviceId), {
      id: deviceId,
      userId: currentUser.uid,
      name: safeName,
      transport,
      endpoint: safeEndpoint,
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, `devices/${deviceId}`);
  }

  return {
    id: deviceId,
    userId: currentUser.uid,
    name: safeName,
    transport,
    endpoint: safeEndpoint,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  };
}

export async function getPairedDevices(): Promise<PairedDeviceRecord[]> {
  const currentUser = auth.currentUser;
  if (!currentUser) return [];

  try {
    const q = query(collection(db, "devices"), where("userId", "==", currentUser.uid));
    const snapshot = await getDocs(q);
    const devices: PairedDeviceRecord[] = [];
    snapshot.forEach((docSnap) => {
      const d = docSnap.data();
      devices.push({
        id: d.id || docSnap.id,
        userId: d.userId,
        name: d.name || "Device",
        transport: d.transport || "wifi",
        endpoint: d.endpoint || "",
        createdAt: formatFirestoreDate(d.createdAt),
        updatedAt: formatFirestoreDate(d.updatedAt),
      });
    });
    return devices.sort((a, b) => (b.createdAt || "").localeCompare(a.createdAt || ""));
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, "devices");
  }
}

export async function deletePairedDevice(deviceId: string): Promise<void> {
  const currentUser = auth.currentUser;
  if (!currentUser) throw new Error("Authentication required.");

  try {
    await deleteDoc(doc(db, "devices", deviceId));
  } catch (err) {
    handleFirestoreError(err, OperationType.DELETE, `devices/${deviceId}`);
  }
}
