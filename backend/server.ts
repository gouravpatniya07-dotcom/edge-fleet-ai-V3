import express from "express";
import http from "http";
import net from "net";
import os from "os";
import fs from "fs";
import path from "path";
import dns from "dns";
import crypto from "crypto";
import { exec, execFile } from "child_process";
import dotenv from "dotenv";
import { GoogleGenAI, Modality, GenerateVideosOperation } from "@google/genai";
import { WebSocketServer, WebSocket } from "ws";

dotenv.config();

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const IS_WINDOWS = process.platform === "win32";

app.set("trust proxy", 1);

// Load provisioned Firebase web/mobile config from workspace root
interface FirebaseAppletConfig {
  projectId: string;
  appId?: string;
  apiKey?: string;
  authDomain?: string;
  firestoreDatabaseId?: string;
  storageBucket?: string;
  messagingSenderId?: string;
  oAuthClientId?: string;
}

function loadFirebaseConfig(): FirebaseAppletConfig | null {
  const candidates = [
    path.join(process.cwd(), "firebase-applet-config.json"),
    path.join(process.cwd(), "..", "firebase-applet-config.json"),
  ];
  for (const filePath of candidates) {
    try {
      if (fs.existsSync(filePath)) {
        const parsed = JSON.parse(fs.readFileSync(filePath, "utf-8"));
        if (parsed && typeof parsed.projectId === "string" && parsed.projectId.trim()) {
          return parsed as FirebaseAppletConfig;
        }
      }
    } catch (err) {
      console.warn("Failed to parse firebase-applet-config.json:", err);
    }
  }
  return null;
}

const firebaseAppletConfig = loadFirebaseConfig();

// CORS middleware supporting Website, Mobile WebView/Capacitor, and Native Android APK clients
const configuredOrigins = (process.env.CORS_ORIGIN || "")
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);

const defaultAllowedOriginPatterns = [
  /^https?:\/\/localhost(?::\d+)?$/i,
  /^https?:\/\/127\.0\.0\.1(?::\d+)?$/i,
  /^capacitor:\/\/localhost$/i,
  /^ionic:\/\/localhost$/i,
  /^https:\/\/[a-z0-9-]+\.run\.app$/i,
];

function isOriginAllowed(origin: string | undefined, hostHeader: string | undefined): boolean {
  if (!origin) return true; // Native Android OkHttp/Retrofit clients have no Origin header
  if (configuredOrigins.length > 0) {
    if (configuredOrigins.includes("*")) return true;
    if (
      configuredOrigins.some(
        (o) => o === origin || (o.startsWith("*.") && origin.endsWith(o.slice(1)))
      )
    ) {
      return true;
    }
  }
  try {
    const parsed = new URL(origin);
    if (hostHeader && parsed.host.toLowerCase() === hostHeader.toLowerCase()) {
      return true;
    }
  } catch {
    return false;
  }
  return defaultAllowedOriginPatterns.some((re) => re.test(origin));
}

app.use((req, res, next) => {
  const origin = req.headers.origin;
  const hostHeader = String(req.headers["x-forwarded-host"] || req.get("host") || "").split(",")[0].trim();
  const isAuthRoute = req.path.startsWith("/api/auth/");

  if (origin && isOriginAllowed(origin, hostHeader)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Vary", "Origin");
    if (!isAuthRoute) {
      res.setHeader("Access-Control-Allow-Credentials", "true");
    }
  } else if (!origin && !isAuthRoute) {
    // Non-browser / native Android clients without Origin header
  }

  res.setHeader("Access-Control-Allow-Methods", "GET,POST,PUT,PATCH,DELETE,OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Requested-With, X-Client-Platform");
  if (req.method === "OPTIONS") {
    return res.sendStatus(204);
  }
  next();
});

// --- Firebase ID Token Verification (RS256 via Google Public x509 Certs, Zero-IAM) ---
export interface VerifiedFirebaseUser {
  uid: string;
  email: string;
  emailVerified: boolean;
  name: string;
  picture: string;
  authTime: number;
}

interface AuthedRequest extends express.Request {
  authUser?: VerifiedFirebaseUser;
}

const FIREBASE_CERTS_URL =
  "https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com";

let cachedCerts: Record<string, string> = {};
let certsExpiresAt = 0;

async function getFirebasePublicCerts(): Promise<Record<string, string>> {
  const now = Date.now();
  if (certsExpiresAt > now && Object.keys(cachedCerts).length > 0) {
    return cachedCerts;
  }
  const resp = await fetch(FIREBASE_CERTS_URL, { signal: AbortSignal.timeout(5000) });
  if (!resp.ok) {
    throw new Error(`Failed to fetch Firebase public certificates (HTTP ${resp.status})`);
  }
  const cacheControl = resp.headers.get("cache-control") || "";
  const maxAgeMatch = cacheControl.match(/max-age=(\d+)/i);
  const maxAgeSec = maxAgeMatch ? Math.max(60, Number(maxAgeMatch[1])) : 3600;
  cachedCerts = (await resp.json()) as Record<string, string>;
  certsExpiresAt = now + maxAgeSec * 1000;
  return cachedCerts;
}

function decodeBase64UrlJson(segment: string): any {
  const padded = segment.replace(/-/g, "+").replace(/_/g, "/");
  const buf = Buffer.from(padded, "base64");
  return JSON.parse(buf.toString("utf-8"));
}

async function verifyFirebaseIdToken(idToken: string): Promise<VerifiedFirebaseUser> {
  const projectId = firebaseAppletConfig?.projectId || process.env.FIREBASE_PROJECT_ID || "";
  if (!projectId) {
    throw new Error("Firebase project is not configured on the backend.");
  }

  const parts = idToken.split(".");
  if (parts.length !== 3) {
    throw new Error("Malformed Firebase ID token.");
  }

  const [headerB64, payloadB64, signatureB64] = parts;
  const header = decodeBase64UrlJson(headerB64);
  const payload = decodeBase64UrlJson(payloadB64);

  if (header?.alg !== "RS256" || typeof header?.kid !== "string" || !header.kid) {
    throw new Error("Unsupported token signing algorithm or missing key ID.");
  }

  let certs = await getFirebasePublicCerts();
  let certPem = certs[header.kid];
  if (!certPem) {
    // Force refresh once in case Google rotated signing keys
    certsExpiresAt = 0;
    certs = await getFirebasePublicCerts();
    certPem = certs[header.kid];
  }
  if (!certPem) {
    throw new Error("Unknown Firebase signing key ID.");
  }

  const verifier = crypto.createVerify("RSA-SHA256");
  verifier.update(`${headerB64}.${payloadB64}`);
  verifier.end();
  const signatureBuf = Buffer.from(signatureB64.replace(/-/g, "+").replace(/_/g, "/"), "base64");
  const isSignatureValid = verifier.verify(certPem, signatureBuf);
  if (!isSignatureValid) {
    throw new Error("Invalid Firebase ID token signature.");
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const expectedIssuer = `https://securetoken.google.com/${projectId}`;

  if (payload.aud !== projectId) {
    throw new Error("Token audience does not match Firebase project.");
  }
  if (payload.iss !== expectedIssuer) {
    throw new Error("Token issuer does not match Firebase project.");
  }
  if (typeof payload.sub !== "string" || payload.sub.length === 0 || payload.sub.length > 128) {
    throw new Error("Token subject (UID) is invalid.");
  }
  if (typeof payload.exp !== "number" || payload.exp <= nowSec) {
    throw new Error("Firebase ID token has expired.");
  }
  if (typeof payload.iat !== "number" || payload.iat > nowSec + 300) {
    throw new Error("Firebase ID token issued-at time is in the future.");
  }
  if (typeof payload.auth_time === "number" && payload.auth_time > nowSec + 300) {
    throw new Error("Firebase ID token auth_time is in the future.");
  }

  return {
    uid: payload.sub,
    email: typeof payload.email === "string" ? payload.email : "",
    emailVerified: Boolean(payload.email_verified),
    name: typeof payload.name === "string" ? payload.name : "",
    picture: typeof payload.picture === "string" ? payload.picture : "",
    authTime: typeof payload.auth_time === "number" ? payload.auth_time : nowSec,
  };
}

function extractBearerToken(req: express.Request): string | null {
  const authHeader = req.headers.authorization;
  if (!authHeader || typeof authHeader !== "string") return null;
  const match = authHeader.match(/^Bearer\s+([A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+)$/);
  return match ? match[1] : null;
}

async function requireFirebaseAuth(req: AuthedRequest, res: express.Response, next: express.NextFunction) {
  const token = extractBearerToken(req);
  if (!token) {
    return res.status(401).json({ ok: false, error: "Authorization: Bearer <firebase_id_token> header is required." });
  }
  try {
    req.authUser = await verifyFirebaseIdToken(token);
    next();
  } catch (err: any) {
    return res.status(401).json({ ok: false, error: err?.message || "Invalid or expired Firebase ID token." });
  }
}

async function optionalFirebaseAuth(req: AuthedRequest, _res: express.Response, next: express.NextFunction) {
  const token = extractBearerToken(req);
  if (token) {
    try {
      req.authUser = await verifyFirebaseIdToken(token);
    } catch {
      // Ignore invalid optional token on public simulator endpoints
    }
  }
  next();
}

// Body parsers with generous limits for audio and images
app.use(express.json({ limit: "50mb" }));
app.use(express.urlencoded({ extended: true, limit: "50mb" }));

// Lazy initializer for Gemini client
let genAIInstance: GoogleGenAI | null = null;
function getGenAI(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey) {
    throw new Error("GEMINI_API_KEY is not configured in the workspace secrets. Please set your Gemini API key in Settings > Secrets.");
  }
  if (!genAIInstance) {
    genAIInstance = new GoogleGenAI({
      apiKey,
      httpOptions: {
        headers: {
          "User-Agent": "aistudio-build",
        },
      },
    });
  }
  return genAIInstance;
}

// 1. Health check
app.get("/api/health", (_req, res) => {
  res.json({
    status: "ok",
    hasApiKey: Boolean(process.env.GEMINI_API_KEY),
    firebaseConfigured: Boolean(firebaseAppletConfig?.projectId),
    firebaseProjectId: firebaseAppletConfig?.projectId || null,
    timestamp: new Date().toISOString(),
  });
});

// Active multi-platform operator sessions (keyed by Firebase UID -> sessionId -> session)
interface OperatorSession {
  sessionId: string;
  uid: string;
  email: string;
  displayName: string;
  platform: "web" | "android" | "mobile-web";
  deviceName: string;
  appVersion: string;
  connectedAt: string;
  lastSeenAt: string;
}

const operatorSessions = new Map<string, Map<string, OperatorSession>>();

function getSessionsForUid(uid: string): OperatorSession[] {
  const map = operatorSessions.get(uid);
  if (!map) return [];
  const cutoff = Date.now() - 24 * 60 * 60 * 1000;
  for (const [sid, s] of map.entries()) {
    if (Date.parse(s.lastSeenAt) < cutoff) {
      map.delete(sid);
    }
  }
  return Array.from(map.values()).sort((a, b) => b.lastSeenAt.localeCompare(a.lastSeenAt));
}

// Authenticated user identity verification endpoint (for Website & Android APK)
app.get("/api/auth/me", requireFirebaseAuth, (req: AuthedRequest, res) => {
  const user = req.authUser!;
  res.json({
    ok: true,
    authenticated: true,
    user: {
      uid: user.uid,
      email: user.email,
      emailVerified: user.emailVerified,
      name: user.name,
      picture: user.picture,
    },
    firebase: {
      projectId: firebaseAppletConfig?.projectId || null,
      firestoreDatabaseId: firebaseAppletConfig?.firestoreDatabaseId || "(default)",
    },
    activeSessions: getSessionsForUid(user.uid),
  });
});

// Register or heartbeat an active Web / Android APK operator session
app.post("/api/auth/session", requireFirebaseAuth, (req: AuthedRequest, res) => {
  const user = req.authUser!;
  const rawPlatform = String(req.body?.platform || "web").trim().toLowerCase();
  const platform: OperatorSession["platform"] =
    rawPlatform === "android" ? "android" : rawPlatform === "mobile-web" ? "mobile-web" : "web";
  const deviceName = String(req.body?.deviceName || (platform === "android" ? "Android APK" : "Browser Client"))
    .trim()
    .slice(0, 100);
  const appVersion = String(req.body?.appVersion || "1.0.0").trim().slice(0, 32);
  const rawSessionId = String(req.body?.sessionId || `${platform}-${deviceName.toLowerCase().replace(/[^a-z0-9]+/g, "-").slice(0, 24)}`).trim();
  const sessionId = rawSessionId.replace(/[^a-zA-Z0-9_\-]/g, "").slice(0, 64) || `${platform}-session`;

  let userMap = operatorSessions.get(user.uid);
  if (!userMap) {
    userMap = new Map<string, OperatorSession>();
    operatorSessions.set(user.uid, userMap);
  }

  const now = new Date().toISOString();
  const prev = userMap.get(sessionId);
  const session: OperatorSession = {
    sessionId,
    uid: user.uid,
    email: user.email,
    displayName: user.name || user.email.split("@")[0] || "Operator",
    platform,
    deviceName,
    appVersion,
    connectedAt: prev?.connectedAt || now,
    lastSeenAt: now,
  };
  userMap.set(sessionId, session);

  res.json({
    ok: true,
    session,
    activeSessions: getSessionsForUid(user.uid),
  });
});

// List own active sessions across Web and Android APK
app.get("/api/auth/sessions", requireFirebaseAuth, (req: AuthedRequest, res) => {
  const user = req.authUser!;
  res.json({
    ok: true,
    sessions: getSessionsForUid(user.uid),
  });
});

// Remove one of the user's own sessions
app.delete("/api/auth/sessions/:sessionId", requireFirebaseAuth, (req: AuthedRequest, res) => {
  const user = req.authUser!;
  const sid = String(req.params.sessionId || "").trim();
  const userMap = operatorSessions.get(user.uid);
  if (userMap) {
    userMap.delete(sid);
  }
  res.json({
    ok: true,
    sessions: getSessionsForUid(user.uid),
  });
});

// Public mobile / Android APK backend & Firebase bootstrap configuration
app.get("/api/mobile/config", (req, res) => {
  const forwardedProto = String(req.headers["x-forwarded-proto"] || req.protocol || "http").split(",")[0].trim();
  const hostHeader = String(req.headers["x-forwarded-host"] || req.get("host") || `localhost:${PORT}`).split(",")[0].trim();
  const wsProto = forwardedProto === "https" ? "wss" : "ws";
  const apiBaseUrl = `${forwardedProto}://${hostHeader}`;

  res.json({
    ok: true,
    service: "EdgeFleet AI Unified Backend (Web + Android APK)",
    apiBaseUrl,
    mobileWebUrl: `${apiBaseUrl}/mobile`,
    wsFleetUrl: `${wsProto}://${hostHeader}/fleet-ws`,
    wsLiveUrl: `${wsProto}://${hostHeader}/live`,
    auth: {
      provider: "firebase-google-signin",
      header: "Authorization: Bearer <firebase_id_token>",
      wsAuthMessage: { type: "auth", token: "<firebase_id_token>" },
    },
    firebase: firebaseAppletConfig
      ? {
          projectId: firebaseAppletConfig.projectId,
          appId: firebaseAppletConfig.appId || "",
          authDomain: firebaseAppletConfig.authDomain || "",
          firestoreDatabaseId: firebaseAppletConfig.firestoreDatabaseId || "(default)",
          storageBucket: firebaseAppletConfig.storageBucket || "",
          messagingSenderId: firebaseAppletConfig.messagingSenderId || "",
          oAuthClientId: firebaseAppletConfig.oAuthClientId || "",
        }
      : null,
    firestoreCollections: {
      users: "/users/{userId}",
      layouts: "/layouts/{layoutId}",
      missions: "/missions/{missionId}",
      devices: "/devices/{deviceId}",
    },
    endpoints: {
      health: "GET /api/health",
      mobileConfig: "GET /api/mobile/config",
      authMe: "GET /api/auth/me",
      authSession: "POST /api/auth/session",
      authSessions: "GET /api/auth/sessions",
      fleetStatus: "GET /api/fleet/status",
      orders: "GET/POST /api/orders",
      robotCommand: "POST /api/robots/:id/command",
      devices: "GET /api/devices",
    },
  });
});

// 2. Multi-turn Chat with Grounding & Role-based System Instructions
app.post("/api/gemini/chat", async (req, res) => {
  try {
    const {
      message,
      history = [],
      model = "gemini-3.5-flash",
      useSearch = false,
      useMaps = false,
      userLocation = null,
      telemetryContext = "",
    } = req.body;

    if (!message || typeof message !== "string") {
      return res.status(400).json({ error: "A non-empty 'message' string is required." });
    }

    const ai = getGenAI();

    // Map model selector
    let selectedModel = "gemini-3.5-flash";
    if (model === "gemini-3.1-pro-preview") selectedModel = "gemini-3.1-pro-preview";
    else if (model === "gemini-3.1-flash-lite") selectedModel = "gemini-3.1-flash-lite";

    // Build system instruction
    let systemInstruction =
      "You are the Autonomous Mobile Robot (AMR) Fleet Operations Copilot in a high-tech automated fulfillment warehouse. " +
      "You understand distributed peer-to-peer trajectory deconfliction, time-space corridor reservations, A* kinematic pathfinding, " +
      "battery management, and throughput optimization. Answer questions accurately and concisely. " +
      "Format key metrics, warnings, or action recommendations clearly with bullet points or markdown.";

    if (telemetryContext) {
      systemInstruction += `\n\n[LIVE WAREHOUSE TELEMETRY SNAPSHOT]:\n${telemetryContext}`;
    }

    // Configure tools
    const tools: any[] = [];
    let toolConfig: any = undefined;

    if (useSearch) {
      tools.push({ googleSearch: {} });
    } else if (useMaps) {
      tools.push({ googleMaps: {} });
      if (userLocation && typeof userLocation.latitude === "number" && typeof userLocation.longitude === "number") {
        toolConfig = {
          retrievalConfig: {
            latLng: {
              latitude: userLocation.latitude,
              longitude: userLocation.longitude,
            },
          },
        };
      }
    }

    // Convert previous chat history
    const contents: any[] = [];
    if (Array.isArray(history) && history.length > 0) {
      for (const h of history) {
        if (h.role === "user" || h.role === "model") {
          contents.push({
            role: h.role,
            parts: [{ text: String(h.text || "") }],
          });
        }
      }
    }
    // Add current user message
    contents.push({
      role: "user",
      parts: [{ text: message }],
    });

    const config: any = {
      systemInstruction,
    };
    if (tools.length > 0) {
      config.tools = tools;
      if (toolConfig) config.toolConfig = toolConfig;
    }

    const response = await ai.models.generateContent({
      model: selectedModel,
      contents,
      config,
    });

    const text = response.text || "No response generated.";
    const groundingChunks = response.candidates?.[0]?.groundingMetadata?.groundingChunks || [];

    res.json({
      text,
      model: selectedModel,
      groundingChunks,
    });
  } catch (err: any) {
    console.error("Chat error:", err);
    res.status(500).json({
      error: err.message || "Failed to process chat request.",
    });
  }
});

// 3. Audio Transcription with gemini-3.5-transcribe
app.post("/api/gemini/transcribe", async (req, res) => {
  try {
    const { audioData, mimeType = "audio/webm" } = req.body;
    if (!audioData) {
      return res.status(400).json({ error: "Missing audioData payload (base64 string)." });
    }

    const ai = getGenAI();
    const cleanBase64 = audioData.replace(/^data:[^;]+;base64,/, "");

    const response = await ai.models.generateContent({
      model: "gemini-3.5-transcribe",
      contents: {
        parts: [
          {
            inlineData: {
              mimeType,
              data: cleanBase64,
            },
          },
          {
            text: "Transcribe the warehouse operator's spoken audio accurately. Output only the transcribed text.",
          },
        ],
      },
    });

    res.json({
      transcription: response.text?.trim() || "",
    });
  } catch (err: any) {
    console.error("Transcription error:", err);
    res.status(500).json({ error: err.message || "Audio transcription failed." });
  }
});

// 4. Image Generation & Editing with gemini-3.1-flash-image
app.post("/api/gemini/generate-image", async (req, res) => {
  try {
    const { prompt, aspectRatio = "1:1", imageSize = "1K" } = req.body;
    if (!prompt) {
      return res.status(400).json({ error: "Prompt is required." });
    }

    const ai = getGenAI();
    const response = await ai.models.generateContent({
      model: "gemini-3.1-flash-image",
      contents: {
        parts: [{ text: prompt }],
      },
      config: {
        imageConfig: {
          aspectRatio,
          imageSize,
        },
      },
    });

    let imageUrl = "";
    let caption = "";

    const parts = response.candidates?.[0]?.content?.parts || [];
    for (const part of parts) {
      if (part.inlineData && part.inlineData.data) {
        const mime = part.inlineData.mimeType || "image/png";
        imageUrl = `data:${mime};base64,${part.inlineData.data}`;
      } else if (part.text) {
        caption += part.text;
      }
    }

    if (!imageUrl) {
      return res.status(500).json({ error: "No image was returned by the model.", details: caption });
    }

    res.json({ imageUrl, caption });
  } catch (err: any) {
    console.error("Image generation error:", err);
    res.status(500).json({ error: err.message || "Failed to generate image." });
  }
});

app.post("/api/gemini/edit-image", async (req, res) => {
  try {
    const { prompt, base64ImageData, mimeType = "image/png" } = req.body;
    if (!prompt || !base64ImageData) {
      return res.status(400).json({ error: "Both prompt and base64ImageData are required." });
    }

    const cleanBase64 = base64ImageData.replace(/^data:[^;]+;base64,/, "");
    const ai = getGenAI();

    const response = await ai.models.generateContent({
      model: "gemini-3.1-flash-image",
      contents: {
        parts: [
          {
            inlineData: {
              data: cleanBase64,
              mimeType,
            },
          },
          {
            text: prompt,
          },
        ],
      },
    });

    let imageUrl = "";
    let caption = "";

    const parts = response.candidates?.[0]?.content?.parts || [];
    for (const part of parts) {
      if (part.inlineData && part.inlineData.data) {
        const mime = part.inlineData.mimeType || "image/png";
        imageUrl = `data:${mime};base64,${part.inlineData.data}`;
      } else if (part.text) {
        caption += part.text;
      }
    }

    if (!imageUrl) {
      return res.status(500).json({ error: "Model did not output an edited image.", details: caption });
    }

    res.json({ imageUrl, caption });
  } catch (err: any) {
    console.error("Image edit error:", err);
    res.status(500).json({ error: err.message || "Failed to edit image." });
  }
});

// 5. Veo 3 Video Generation: veo-3.1-fast-generate-preview
app.post("/api/gemini/generate-video", async (req, res) => {
  try {
    const {
      prompt,
      startingImageBase64 = null,
      mimeType = "image/png",
      aspectRatio = "16:9",
      resolution = "720p",
    } = req.body;

    const ai = getGenAI();
    const payload: any = {
      model: "veo-3.1-fast-generate-preview",
      config: {
        numberOfVideos: 1,
        aspectRatio: aspectRatio === "9:16" ? "9:16" : "16:9",
        resolution: resolution === "1080p" ? "1080p" : "720p",
      },
    };

    if (prompt) {
      payload.prompt = prompt;
    }

    if (startingImageBase64) {
      const cleanBase64 = startingImageBase64.replace(/^data:[^;]+;base64,/, "");
      payload.image = {
        imageBytes: cleanBase64,
        mimeType,
      };
    }

    if (!payload.prompt && !payload.image) {
      return res.status(400).json({ error: "Must supply either a text prompt or an image to animate." });
    }

    const operation = await ai.models.generateVideos(payload);
    res.json({
      operationName: operation.name,
      status: "started",
    });
  } catch (err: any) {
    console.error("Veo video generation error:", err);
    res.status(500).json({ error: err.message || "Failed to initiate video generation." });
  }
});

app.post("/api/gemini/video-status", async (req, res) => {
  try {
    const { operationName } = req.body;
    if (!operationName) {
      return res.status(400).json({ error: "operationName is required." });
    }

    const ai = getGenAI();
    const op = new GenerateVideosOperation();
    op.name = operationName;
    const updated = await ai.operations.getVideosOperation({ operation: op });

    res.json({
      done: Boolean(updated.done),
      error: updated.error || null,
      hasVideo: Boolean(updated.response?.generatedVideos?.[0]?.video?.uri),
    });
  } catch (err: any) {
    console.error("Video status polling error:", err);
    res.status(500).json({ error: err.message || "Failed to check video status." });
  }
});

app.post("/api/gemini/video-download", async (req, res) => {
  try {
    const { operationName } = req.body;
    if (!operationName) {
      return res.status(400).json({ error: "operationName is required." });
    }

    const apiKey = process.env.GEMINI_API_KEY;
    if (!apiKey) throw new Error("GEMINI_API_KEY missing");

    const ai = getGenAI();
    const op = new GenerateVideosOperation();
    op.name = operationName;
    const updated = await ai.operations.getVideosOperation({ operation: op });

    const uri = updated.response?.generatedVideos?.[0]?.video?.uri;
    if (!uri) {
      return res.status(404).json({ error: "Video URI not found or video generation not yet completed." });
    }

    const videoRes = await fetch(uri, {
      headers: { "x-goog-api-key": apiKey },
    });

    if (!videoRes.ok) {
      return res.status(videoRes.status).json({ error: `Downstream video fetch failed with HTTP ${videoRes.status}` });
    }

    res.setHeader("Content-Type", "video/mp4");
    if (videoRes.body) {
      // @ts-ignore
      const reader = videoRes.body.getReader();
      const pump = async () => {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          res.write(value);
        }
        res.end();
      };
      await pump();
    } else {
      res.end();
    }
  } catch (err: any) {
    console.error("Video download error:", err);
    res.status(500).json({ error: err.message || "Video download failed." });
  }
});

// 6. Music Generation with Lyria: lyria-3-clip-preview & lyria-3-pro-preview
app.post("/api/gemini/generate-music", async (req, res) => {
  try {
    const {
      prompt = "Futuristic warehouse ambient soundscape with rhythmic mechanical pulses and calm melodic synth pads",
      model = "lyria-3-clip-preview",
      imageBase64 = null,
      mimeType = "image/jpeg",
    } = req.body;

    const selectedModel = model === "lyria-3-pro-preview" ? "lyria-3-pro-preview" : "lyria-3-clip-preview";
    const ai = getGenAI();

    let contents: any = prompt;
    if (imageBase64) {
      const cleanBase64 = imageBase64.replace(/^data:[^;]+;base64,/, "");
      contents = {
        parts: [
          { text: prompt },
          { inlineData: { data: cleanBase64, mimeType } },
        ],
      };
    }

    const responseStream = await ai.models.generateContentStream({
      model: selectedModel,
      contents,
    });

    let audioBase64 = "";
    let lyrics = "";
    let audioMimeType = "audio/wav";

    for await (const chunk of responseStream) {
      const parts = chunk.candidates?.[0]?.content?.parts;
      if (!parts) continue;
      for (const part of parts) {
        if (part.inlineData?.data) {
          if (!audioBase64 && part.inlineData.mimeType) {
            audioMimeType = part.inlineData.mimeType;
          }
          audioBase64 += part.inlineData.data;
        }
        if (part.text && !lyrics) {
          lyrics = part.text;
        }
      }
    }

    if (!audioBase64) {
      return res.status(500).json({ error: "No audio generated by Lyria model." });
    }

    res.json({
      audioBase64,
      mimeType: audioMimeType,
      lyrics,
      model: selectedModel,
    });
  } catch (err: any) {
    console.error("Lyria music generation error:", err);
    res.status(500).json({ error: err.message || "Music generation failed." });
  }
});

// Create HTTP server to mount both Express and WebSocket
const server = http.createServer(app);

// --- FLEET TELEMETRY, ORDER DISPATCH & MOBILE HUB (/fleet-ws + REST) ---
interface FleetOrder {
  id: string;
  robotId: string;
  assignedRobotId: string | null;
  pickupId: string;
  pickupName: string;
  dropoffId: string;
  dropoffName: string;
  priority: number;
  note: string;
  source: string;
  status: "QUEUED" | "GOING_TO_PICKUP" | "DELIVERING" | "DELIVERED" | "CANCELLED";
  createdByUid?: string | null;
  createdByEmail?: string | null;
  createdAt: string;
  updatedAt: string;
}

let nextOrderNum = 101;
const fleetOrders: FleetOrder[] = [];
const hardwareBots = new Map<string, { id: string; lastSeen: number; telemetry: any }>();

const fleetState: {
  updatedAt: string | null;
  simTime: number;
  totalDeliveries: number;
  totalDeconflictions: number;
  totalCollisions: number;
  dashboardConnected: boolean;
  fleet: any[];
  stations: any[];
} = {
  updatedAt: null,
  simTime: 0,
  totalDeliveries: 0,
  totalDeconflictions: 0,
  totalCollisions: 0,
  dashboardConnected: false,
  fleet: [],
  stations: [],
};

function getLocalLanIps(): string[] {
  const nets = os.networkInterfaces();
  const ips: string[] = [];
  for (const name of Object.keys(nets)) {
    for (const net of nets[name] || []) {
      if (net.family === "IPv4" && !net.internal) {
        ips.push(net.address);
      }
    }
  }
  return ips;
}

const fleetWss = new WebSocketServer({ noServer: true });
const dashboardClients = new Set<WebSocket>();
const mobileClients = new Set<WebSocket>();
const botClients = new Map<WebSocket, string>();
const wsAuthUsers = new Map<WebSocket, VerifiedFirebaseUser>();

function sendWsJson(ws: WebSocket, data: unknown) {
  if (ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify(data));
  }
}

function broadcastToSet(clients: Set<WebSocket>, data: unknown) {
  const payload = JSON.stringify(data);
  for (const client of clients) {
    if (client.readyState === WebSocket.OPEN) {
      client.send(payload);
    }
  }
}

function broadcastAllFleetClients(data: unknown) {
  broadcastToSet(dashboardClients, data);
  broadcastToSet(mobileClients, data);
}

function createAndDispatchOrder(input: {
  robotId?: string;
  pickupId: string;
  pickupName?: string;
  dropoffId: string;
  dropoffName?: string;
  priority?: number;
  note?: string;
  source?: string;
  createdByUid?: string | null;
  createdByEmail?: string | null;
}): FleetOrder {
  const now = new Date().toISOString();
  const pickupStation = fleetState.stations.find((s: any) => s.id === input.pickupId);
  const dropoffStation = fleetState.stations.find((s: any) => s.id === input.dropoffId);

  const order: FleetOrder = {
    id: `ORD-${nextOrderNum++}`,
    robotId: input.robotId || "AUTO",
    assignedRobotId: input.robotId && input.robotId !== "AUTO" ? input.robotId : null,
    pickupId: input.pickupId,
    pickupName: input.pickupName || pickupStation?.name || input.pickupId,
    dropoffId: input.dropoffId,
    dropoffName: input.dropoffName || dropoffStation?.name || input.dropoffId,
    priority: Math.max(1, Math.min(5, Number(input.priority) || 3)),
    note: String(input.note || "").slice(0, 120),
    source: input.source || "mobile",
    status: "QUEUED",
    createdByUid: input.createdByUid || null,
    createdByEmail: input.createdByEmail || null,
    createdAt: now,
    updatedAt: now,
  };

  fleetOrders.unshift(order);
  if (fleetOrders.length > 80) fleetOrders.pop();

  broadcastAllFleetClients({ type: "orders_update", orders: fleetOrders });
  broadcastToSet(dashboardClients, { type: "dispatch_order", order });

  // Also relay to any connected hardware bot matching the target
  for (const [botWs, botId] of botClients.entries()) {
    if (order.robotId === "AUTO" || order.robotId === botId) {
      sendWsJson(botWs, { type: "dispatch_order", order });
    }
  }

  return order;
}

function buildHubUrls(req: express.Request) {
  const ips = getLocalLanIps();
  const primaryIp = ips[0] || "localhost";
  const forwardedProto = String(req.headers["x-forwarded-proto"] || req.protocol || "http").split(",")[0].trim();
  const hostHeader = String(req.headers["x-forwarded-host"] || req.get("host") || `localhost:${PORT}`).split(",")[0].trim();
  const isLocalHost = /^localhost(?::|$)|^127\.0\.0\.1(?::|$)/.test(hostHeader);
  const wsProto = forwardedProto === "https" ? "wss" : "ws";

  return {
    ips,
    wsHubUrl: isLocalHost && IS_WINDOWS ? `ws://${primaryIp}:${PORT}/fleet-ws` : `${wsProto}://${hostHeader}/fleet-ws`,
    mobileUrl: isLocalHost && IS_WINDOWS ? `http://${primaryIp}:${PORT}/mobile` : `${forwardedProto}://${hostHeader}/mobile`,
    localMobileUrl: `http://localhost:${PORT}/mobile`,
  };
}

app.get("/api/network-info", (req, res) => {
  const urls = buildHubUrls(req);
  res.json({
    port: PORT,
    cloudMode: !IS_WINDOWS,
    ips: urls.ips,
    mobileUrl: urls.mobileUrl,
    localMobileUrl: urls.localMobileUrl,
    wsHubUrl: urls.wsHubUrl,
  });
});

// --- REAL WI-FI & BLUETOOTH DEVICE CONNECTION MANAGER ---
interface ConnectedDevice {
  id: string;
  name: string;
  transport: "wifi" | "windows-bt" | "bluetooth-ble" | "bluetooth-serial";
  endpoint: string;
  status: "CONNECTED" | "DISCONNECTED";
  latencyMs: number | null;
  connectedAt: string;
  lastPingAt: string;
  details?: string;
}

const connectedDevices = new Map<string, ConnectedDevice>();

function runPowerShell(script: string, timeoutMs = 8000): Promise<string> {
  if (!IS_WINDOWS) return Promise.resolve("");
  const full = `$ProgressPreference = 'SilentlyContinue'\n$ErrorActionPreference = 'SilentlyContinue'\n${script}`;
  const encoded = Buffer.from(full, "utf16le").toString("base64");
  return new Promise((resolve, reject) => {
    execFile("powershell.exe", ["-NoProfile", "-EncodedCommand", encoded], { timeout: timeoutMs }, (err, stdout) => {
      if (err && !stdout) return reject(err);
      resolve(stdout || "");
    });
  });
}

function runExecFile(cmd: string, args: string[], timeoutMs = 4000): Promise<string> {
  return new Promise((resolve, reject) => {
    execFile(cmd, args, { timeout: timeoutMs }, (err, stdout) => {
      if (err && !stdout) return reject(err);
      resolve(stdout || "");
    });
  });
}

function pingHost(host: string, timeoutMs = 1300): Promise<number> {
  return new Promise((resolve, reject) => {
    const start = Date.now();
    const cmd = IS_WINDOWS ? "ping.exe" : "ping";
    const args = IS_WINDOWS
      ? ["-n", "1", "-w", String(timeoutMs), host]
      : ["-c", "1", "-W", String(Math.max(1, Math.ceil(timeoutMs / 1000))), host];
    execFile(cmd, args, { timeout: timeoutMs + 1000 }, (err, stdout) => {
      const out = stdout || "";
      if (/TTL=/i.test(out) || /bytes from/i.test(out)) {
        const m = out.match(/time[=<]\s*([\d.]+)\s*ms/i);
        const rtt = m ? Math.max(1, Math.round(Number(m[1]))) : Math.max(1, Date.now() - start);
        return resolve(rtt);
      }
      reject(err || new Error(`ICMP ping timeout for ${host}`));
    });
  });
}

function probeTcpPort(host: string, port: number, timeoutMs = 2000): Promise<number> {
  return new Promise((resolve, reject) => {
    const start = Date.now();
    const socket = net.createConnection({ host, port });
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error(`TCP timeout connecting to ${host}:${port}`));
    }, timeoutMs);

    socket.once("connect", () => {
      clearTimeout(timer);
      const rtt = Math.max(1, Date.now() - start);
      socket.end();
      resolve(rtt);
    });

    socket.once("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
}

function probeWsEndpoint(url: string, timeoutMs = 3000): Promise<number> {
  return new Promise((resolve, reject) => {
    const start = Date.now();
    const probeWs = new WebSocket(url);
    const timer = setTimeout(() => {
      try {
        probeWs.terminate();
      } catch (_) {}
      reject(new Error(`WebSocket timeout connecting to ${url}`));
    }, timeoutMs);

    probeWs.once("open", () => {
      clearTimeout(timer);
      const rtt = Math.max(1, Date.now() - start);
      try {
        probeWs.close();
      } catch (_) {}
      resolve(rtt);
    });

    probeWs.once("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
}

async function getWifiInterfaceInfo() {
  if (!IS_WINDOWS) {
    return { ssid: null, state: null, signal: null, radio: null, band: null, rxRate: null, txRate: null };
  }
  try {
    const stdout = await runExecFile("netsh", ["wlan", "show", "interfaces"], 2500);
    const pick = (re: RegExp) => stdout.match(re)?.[1]?.trim() || null;
    return {
      ssid: pick(/^\s*SSID\s*:\s*(.+)$/m),
      state: pick(/^\s*State\s*:\s*(.+)$/m),
      signal: pick(/^\s*Signal\s*:\s*(.+)$/m),
      radio: pick(/^\s*Radio type\s*:\s*(.+)$/m),
      band: pick(/^\s*Band\s*:\s*(.+)$/m),
      rxRate: pick(/^\s*Receive rate \(Mbps\)\s*:\s*(.+)$/m),
      txRate: pick(/^\s*Transmit rate \(Mbps\)\s*:\s*(.+)$/m),
    };
  } catch {
    return { ssid: null, state: null, signal: null, radio: null, band: null, rxRate: null, txRate: null };
  }
}

async function scanNearbyWifiNetworks(currentSsid: string | null) {
  if (!IS_WINDOWS) return [];
  try {
    const stdout = await runExecFile("netsh", ["wlan", "show", "networks", "mode=bssid"], 3500);
    const bySsid = new Map<string, { ssid: string; signal: number; band: string; auth: string; radio: string; isCurrent: boolean }>();
    const blocks = stdout.split(/(?=^\s*SSID\s+\d+\s*:)/m);

    for (const block of blocks) {
      const ssidMatch = block.match(/^[ \t]*SSID[ \t]+\d+[ \t]*:[ \t]*([^\r\n]*)/m);
      if (!ssidMatch) continue;
      const ssid = ssidMatch[1].trim();
      if (!ssid || /^Network type\s*:/i.test(ssid)) continue;
      const auth = block.match(/^[ \t]*Authentication[ \t]*:[ \t]*([^\r\n]+)/m)?.[1]?.trim() || "Open";
      const sigMatches = Array.from(block.matchAll(/^[ \t]*Signal[ \t]*:[ \t]*(\d+)%/gm)).map((m) => Number(m[1]));
      const signal = sigMatches.length > 0 ? Math.max(...sigMatches) : 0;
      const band = block.match(/^[ \t]*Band[ \t]*:[ \t]*([^\r\n]+)/m)?.[1]?.trim() || "2.4 GHz";
      const radio = block.match(/^[ \t]*Radio type[ \t]*:[ \t]*([^\r\n]+)/m)?.[1]?.trim() || "";
      const prev = bySsid.get(ssid);
      if (!prev || signal > prev.signal) {
        bySsid.set(ssid, { ssid, signal, band, auth, radio, isCurrent: Boolean(currentSsid && ssid === currentSsid) });
      }
    }
    return Array.from(bySsid.values()).sort((a, b) => Number(b.isCurrent) - Number(a.isCurrent) || b.signal - a.signal);
  } catch {
    return [];
  }
}

async function scanLanDevices() {
  if (!IS_WINDOWS) return [];
  try {
    const lanIps = getLocalLanIps();
    const prefixes = lanIps.map((ip) => ip.split(".").slice(0, 3).join(".") + ".");
    const stdout = await runExecFile("arp", ["-a"], 2500);
    const candidates: { ip: string; mac: string; type: string }[] = [];
    const seen = new Set<string>();

    for (const line of stdout.split(/\r?\n/)) {
      const m = line.match(/^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f-]{17})\s+(dynamic|static)/i);
      if (!m) continue;
      const ip = m[1];
      const mac = m[2].replace(/-/g, ":").toUpperCase();
      if (mac === "FF:FF:FF:FF:FF:FF" || ip.endsWith(".255") || /^(224|239|255)\./.test(ip)) continue;
      if (prefixes.length > 0 && !prefixes.some((p) => ip.startsWith(p))) continue;
      if (seen.has(ip)) continue;
      seen.add(ip);
      candidates.push({ ip, mac, type: m[3].toLowerCase() });
    }

    const probed = await Promise.all(
      candidates.slice(0, 14).map(async (c) => {
        let reachable = false;
        let latencyMs: number | null = null;
        let openPort: number | null = null;
        let hostname: string | null = null;

        try {
          latencyMs = await pingHost(c.ip, 700);
          reachable = true;
        } catch {}

        if (reachable) {
          for (const p of [3000, 80, 8080, 81]) {
            try {
              await probeTcpPort(c.ip, p, 350);
              openPort = p;
              break;
            } catch {}
          }
          try {
            const names = await Promise.race([
              dns.promises.reverse(c.ip),
              new Promise<string[]>((res) => setTimeout(() => res([]), 400)),
            ]);
            if (names.length > 0) hostname = names[0];
          } catch {}
        }

        return {
          ip: c.ip,
          mac: c.mac,
          hostname,
          reachable,
          latencyMs,
          openPort,
          isGateway: c.ip.endsWith(".1"),
        };
      })
    );

    return probed
      .filter((d) => d.reachable)
      .sort((a, b) => Number(b.openPort !== null) - Number(a.openPort !== null) || Number(a.isGateway) - Number(b.isGateway));
  } catch {
    return [];
  }
}

async function listWindowsComPorts(): Promise<{ port: string; name: string }[]> {
  try {
    const out = await runPowerShell(
      `Get-CimInstance Win32_PnPEntity | Where-Object { $_.Name -match '\\(COM\\d+\\)' } | Select-Object -ExpandProperty Name`,
      4500
    );
    const ports: { port: string; name: string }[] = [];
    for (const line of out.split(/\r?\n/)) {
      const trimmed = line.trim();
      const m = trimmed.match(/\((COM\d+)\)/i);
      if (m) ports.push({ port: m[1].toUpperCase(), name: trimmed });
    }
    return ports;
  } catch {
    return [];
  }
}

function formatBtMac(rawHex: string): string {
  const clean = rawHex.replace(/[^0-9A-Fa-f]/g, "").toUpperCase();
  if (clean.length !== 12) return clean;
  return clean.match(/.{2}/g)!.join(":");
}

async function scanWindowsBluetooth() {
  if (!IS_WINDOWS) {
    return { adapter: null, devices: [], ports: [], cloudMode: true };
  }
  const ps = `
$adapter = Get-PnpDevice -Class Bluetooth | Where-Object { $_.InstanceId -match '^(USB|ACPI)\\\\' } | Select-Object -First 1 FriendlyName, Status
$devices = Get-PnpDevice -Class Bluetooth | Where-Object { $_.InstanceId -match '^(BTHENUM\\\\DEV_|BTHLEDevice\\\\|BTHLE\\\\)' } | ForEach-Object {
  $conn = (Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName 'DEVPKEY_Device_IsConnected').Data
  [PSCustomObject]@{
    name = $_.FriendlyName
    status = $_.Status
    present = $_.Present
    connected = [bool]$conn
    instanceId = $_.InstanceId
    kind = if ($_.InstanceId -match '^BTHLE') { 'BLE' } else { 'Classic' }
  }
}
$ports = Get-CimInstance Win32_PnPEntity | Where-Object { $_.Name -match '\\(COM\\d+\\)' } | ForEach-Object { $_.Name }
[PSCustomObject]@{
  adapter = if ($adapter) { @{ name = $adapter.FriendlyName; status = $adapter.Status } } else { $null }
  devices = @($devices)
  ports = @($ports)
} | ConvertTo-Json -Depth 4 -Compress
`;
  try {
    const out = await runPowerShell(ps, 7000);
    const parsed = out.trim() ? JSON.parse(out.trim()) : {};
    const seen = new Set<string>();
    const devices = (Array.isArray(parsed.devices) ? parsed.devices : [])
      .map((d: any) => {
        const macMatch = String(d.instanceId || "").match(/(?:DEV_|BTHLEDevice\\.*?_)([0-9A-Fa-f]{12})/i);
        const macHex = macMatch ? macMatch[1].toUpperCase() : "";
        const mac = macHex ? formatBtMac(macHex) : "";
        return {
          name: String(d.name || "Bluetooth Device"),
          mac,
          macHex,
          kind: String(d.kind || "Classic"),
          connected: Boolean(d.connected),
          present: Boolean(d.present),
          status: String(d.status || "OK"),
          instanceId: String(d.instanceId || ""),
        };
      })
      .filter((d: any) => {
        const key = d.macHex || d.instanceId;
        if (!key || seen.has(key)) return false;
        seen.add(key);
        return true;
      });

    const ports: { port: string; name: string }[] = [];
    for (const line of Array.isArray(parsed.ports) ? parsed.ports : []) {
      const m = String(line).match(/\((COM\d+)\)/i);
      if (m) ports.push({ port: m[1].toUpperCase(), name: String(line).trim() });
    }

    return { adapter: parsed.adapter || null, devices, ports };
  } catch {
    return { adapter: null, devices: [], ports: [] };
  }
}

async function probeWindowsBluetooth(macHex: string, kind: string) {
  const cleanHex = macHex.replace(/[^0-9A-Fa-f]/g, "").toUpperCase();
  if (cleanHex.length !== 12) {
    throw new Error("Invalid Bluetooth MAC address.");
  }
  const start = Date.now();
  const isBle = kind.toUpperCase() === "BLE";
  const ps = isBle
    ? `
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation\`1' })[0]
Function Await($WinRtTask, $ResultType) {
  $asTask = $asTaskGeneric.MakeGenericMethod($ResultType)
  $netTask = $asTask.Invoke($null, @($WinRtTask))
  if (-not $netTask.Wait(5000)) { return $null }
  return $netTask.Result
}
[Windows.Devices.Bluetooth.BluetoothLEDevice,Windows.Devices.Bluetooth,ContentType=WindowsRuntime] | Out-Null
[Windows.Devices.Bluetooth.GenericAttributeProfile.GattDeviceServicesResult,Windows.Devices.Bluetooth,ContentType=WindowsRuntime] | Out-Null
$dev = Await ([Windows.Devices.Bluetooth.BluetoothLEDevice]::FromBluetoothAddressAsync([uint64]0x${cleanHex})) ([Windows.Devices.Bluetooth.BluetoothLEDevice])
if ($dev) {
  $gatt = Await ($dev.GetGattServicesAsync([Windows.Devices.Bluetooth.BluetoothCacheMode]::Uncached)) ([Windows.Devices.Bluetooth.GenericAttributeProfile.GattDeviceServicesResult])
  $cnt = 0
  if ($gatt -and $gatt.Services) { $cnt = @($gatt.Services).Count }
  [PSCustomObject]@{ ok = $true; name = $dev.Name; status = $dev.ConnectionStatus.ToString(); services = $cnt; result = if ($gatt) { $gatt.Status.ToString() } else { 'Timeout' } } | ConvertTo-Json -Compress
} else {
  '{"ok":false,"status":"NotFound"}'
}
`
    : `
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation\`1' })[0]
Function Await($WinRtTask, $ResultType) {
  $asTask = $asTaskGeneric.MakeGenericMethod($ResultType)
  $netTask = $asTask.Invoke($null, @($WinRtTask))
  if (-not $netTask.Wait(5000)) { return $null }
  return $netTask.Result
}
[Windows.Devices.Bluetooth.BluetoothDevice,Windows.Devices.Bluetooth,ContentType=WindowsRuntime] | Out-Null
[Windows.Devices.Bluetooth.Rfcomm.RfcommDeviceServicesResult,Windows.Devices.Bluetooth,ContentType=WindowsRuntime] | Out-Null
$dev = Await ([Windows.Devices.Bluetooth.BluetoothDevice]::FromBluetoothAddressAsync([uint64]0x${cleanHex})) ([Windows.Devices.Bluetooth.BluetoothDevice])
if ($dev) {
  $rf = Await ($dev.GetRfcommServicesAsync([Windows.Devices.Bluetooth.BluetoothCacheMode]::Uncached)) ([Windows.Devices.Bluetooth.Rfcomm.RfcommDeviceServicesResult])
  $cnt = 0
  if ($rf -and $rf.Services) { $cnt = @($rf.Services).Count }
  [PSCustomObject]@{ ok = $true; name = $dev.Name; status = $dev.ConnectionStatus.ToString(); services = $cnt; result = if ($rf) { $rf.Error.ToString() } else { 'Timeout' } } | ConvertTo-Json -Compress
} else {
  '{"ok":false,"status":"NotFound"}'
}
`;
  const out = await runPowerShell(ps, 10000);
  const latencyMs = Math.max(1, Date.now() - start);
  const parsed = out.trim() ? JSON.parse(out.trim()) : { ok: false, status: "NoResponse" };
  return { ...parsed, latencyMs };
}

app.get("/api/devices", async (req, res) => {
  const iface = await getWifiInterfaceInfo();
  const urls = buildHubUrls(req);
  res.json({
    cloudMode: !IS_WINDOWS,
    ssid: iface.ssid,
    wifi: iface,
    ips: urls.ips,
    wsHubUrl: urls.wsHubUrl,
    wsClients: {
      dashboard: dashboardClients.size,
      mobile: mobileClients.size,
      bots: botClients.size,
    },
    devices: Array.from(connectedDevices.values()),
  });
});

app.get("/api/devices/ports", async (_req, res) => {
  const ports = await listWindowsComPorts();
  res.json({ ports });
});

app.get("/api/devices/wifi-scan", async (req, res) => {
  const iface = await getWifiInterfaceInfo();
  const urls = buildHubUrls(req);
  const [networks, lanDevices] = await Promise.all([
    scanNearbyWifiNetworks(iface.ssid),
    scanLanDevices(),
  ]);
  res.json({
    cloudMode: !IS_WINDOWS,
    iface,
    ips: urls.ips,
    wsHubUrl: urls.wsHubUrl,
    mobileUrl: urls.mobileUrl,
    networks,
    lanDevices,
    wsClients: {
      dashboard: dashboardClients.size,
      mobile: mobileClients.size,
      bots: botClients.size,
    },
  });
});

app.post("/api/devices/wifi-join", async (req, res) => {
  if (!IS_WINDOWS) {
    return res.status(400).json({ ok: false, error: "Wi-Fi interface switching is only supported on a local Windows host." });
  }
  const ssid = String(req.body?.ssid || "").trim();
  if (!ssid || /[\r\n"&|<>]/.test(ssid)) {
    return res.status(400).json({ ok: false, error: "Valid Wi-Fi SSID is required." });
  }
  try {
    const out = await runExecFile("netsh", ["wlan", "connect", `name=${ssid}`], 4000);
    if (/no profile/i.test(out)) {
      return res.status(400).json({
        ok: false,
        error: `No saved Windows Wi-Fi profile for "${ssid}". Connect once in Windows Wi-Fi menu first.`,
      });
    }
    await new Promise((r) => setTimeout(r, 1200));
    const iface = await getWifiInterfaceInfo();
    res.json({ ok: true, message: out.trim() || `Connecting to ${ssid}`, iface });
  } catch (err: any) {
    res.status(500).json({ ok: false, error: err?.message || "Failed to switch Wi-Fi network." });
  }
});

app.post("/api/devices/connect-wifi", async (req, res) => {
  try {
    const { deviceId = "AMR-WIFI-05", address = "", port = "auto" } = req.body || {};
    const cleanId = String(deviceId).trim() || "AMR-WIFI-05";
    const rawAddr = String(address).trim();
    if (!rawAddr) {
      return res.status(400).json({ ok: false, error: "Wi-Fi IP address or URL is required." });
    }

    let latencyMs = 0;
    let endpointLabel = rawAddr;
    let details = "";

    if (rawAddr.startsWith("ws://") || rawAddr.startsWith("wss://")) {
      latencyMs = await probeWsEndpoint(rawAddr);
      details = `WebSocket connected (${latencyMs}ms RTT)`;
    } else if (rawAddr.startsWith("http://") || rawAddr.startsWith("https://")) {
      const start = Date.now();
      const resp = await fetch(rawAddr, { signal: AbortSignal.timeout(3000) });
      latencyMs = Math.max(1, Date.now() - start);
      endpointLabel = `${rawAddr} (HTTP ${resp.status})`;
      details = `HTTP ${resp.status} verified (${latencyMs}ms RTT)`;
    } else {
      const [hostPart, inlinePort] = rawAddr.split(":");
      const host = hostPart.trim();
      const requestedPort = inlinePort
        ? Number(inlinePort)
        : port === "auto" || port === "" || port === null || port === undefined
        ? null
        : Number(port);

      if (requestedPort && Number.isFinite(requestedPort)) {
        try {
          latencyMs = await probeTcpPort(host, requestedPort, 1800);
          endpointLabel = `${host}:${requestedPort}`;
          details = `Wi-Fi TCP:${requestedPort} verified (${latencyMs}ms RTT)`;
        } catch (tcpErr: any) {
          // If TCP port is closed (e.g., phone/tablet/router), verify host presence over Wi-Fi ICMP ping
          try {
            latencyMs = await pingHost(host, 1400);
            endpointLabel = `${host} (ICMP)`;
            details = `Wi-Fi host online (${latencyMs}ms ping · port ${requestedPort} closed)`;
          } catch {
            throw tcpErr;
          }
        }
      } else {
        // Auto mode: check ICMP first + detect any common open robot/hub port
        latencyMs = await pingHost(host, 1400);
        let foundPort: number | null = null;
        for (const candidatePort of [3000, 80, 8080, 81]) {
          try {
            await probeTcpPort(host, candidatePort, 400);
            foundPort = candidatePort;
            break;
          } catch {}
        }
        endpointLabel = foundPort ? `${host}:${foundPort}` : `${host} (ICMP)`;
        details = foundPort
          ? `Wi-Fi TCP:${foundPort} online (${latencyMs}ms RTT)`
          : `Wi-Fi host online via ICMP (${latencyMs}ms RTT)`;
      }
    }

    const now = new Date().toISOString();
    const device: ConnectedDevice = {
      id: cleanId,
      name: cleanId,
      transport: "wifi",
      endpoint: endpointLabel,
      status: "CONNECTED",
      latencyMs,
      connectedAt: now,
      lastPingAt: now,
      details,
    };

    connectedDevices.set(cleanId, device);
    hardwareBots.set(cleanId, { id: cleanId, lastSeen: Date.now(), telemetry: { transport: "wifi", endpoint: endpointLabel, latencyMs } });
    broadcastAllFleetClients({ type: "devices_update", devices: Array.from(connectedDevices.values()) });

    res.json({ ok: true, device, latencyMs });
  } catch (err: any) {
    res.status(502).json({
      ok: false,
      error: err?.message || "Could not reach Wi-Fi device on network.",
    });
  }
});

app.get("/api/devices/bluetooth-scan", async (_req, res) => {
  const result = await scanWindowsBluetooth();
  res.json(result);
});

app.post("/api/devices/bluetooth-connect", async (req, res) => {
  if (!IS_WINDOWS) {
    return res.status(400).json({ ok: false, error: "Native Windows Bluetooth probe requires local Windows hub; use Browser Web Bluetooth (BLE) over HTTPS instead." });
  }
  const { name = "BT-Device", mac = "", macHex = "", kind = "Classic" } = req.body || {};
  const hex = String(macHex || mac).replace(/[^0-9A-Fa-f]/g, "").toUpperCase();
  if (hex.length !== 12) {
    return res.status(400).json({ ok: false, error: "Valid Bluetooth MAC address is required." });
  }

  try {
    const probe = await probeWindowsBluetooth(hex, String(kind));
    if (!probe.ok || probe.status !== "Connected") {
      return res.status(502).json({
        ok: false,
        error: `${name} is ${probe.status || "Disconnected"} (make sure Bluetooth is ON & device is in range, or open Windows Bluetooth settings to reconnect).`,
        probe,
      });
    }

    const formattedMac = formatBtMac(hex);
    const devId = `${String(name).trim() || "BT-Device"}`;
    const now = new Date().toISOString();
    const svcCount = Array.isArray(probe.services) ? probe.services.length : Number(probe.services || 0);
    const device: ConnectedDevice = {
      id: devId,
      name: String(name),
      transport: "windows-bt",
      endpoint: formattedMac,
      status: "CONNECTED",
      latencyMs: probe.latencyMs,
      connectedAt: now,
      lastPingAt: now,
      details: `Windows Bluetooth ${kind} · ${svcCount} RFCOMM/GATT services active`,
    };

    connectedDevices.set(devId, device);
    hardwareBots.set(devId, { id: devId, lastSeen: Date.now(), telemetry: { transport: "windows-bt", mac: formattedMac, kind } });
    broadcastAllFleetClients({ type: "devices_update", devices: Array.from(connectedDevices.values()) });
    res.json({ ok: true, device, probe });
  } catch (err: any) {
    res.status(502).json({ ok: false, error: err?.message || "Windows Bluetooth connection failed." });
  }
});

app.post("/api/devices/bluetooth-settings", (_req, res) => {
  if (IS_WINDOWS) {
    exec("start ms-settings:bluetooth", () => {});
  }
  res.json({ ok: IS_WINDOWS });
});

app.post("/api/devices/register", (req, res) => {
  const { id, name, transport = "bluetooth-ble", endpoint = "", details = "" } = req.body || {};
  const cleanId = String(id || name || `DEV-${Date.now()}`).trim();
  const now = new Date().toISOString();
  const device: ConnectedDevice = {
    id: cleanId,
    name: String(name || cleanId),
    transport,
    endpoint: String(endpoint || transport),
    status: "CONNECTED",
    latencyMs: 0,
    connectedAt: now,
    lastPingAt: now,
    details: String(details || ""),
  };
  connectedDevices.set(cleanId, device);
  hardwareBots.set(cleanId, { id: cleanId, lastSeen: Date.now(), telemetry: { transport, endpoint } });
  broadcastAllFleetClients({ type: "devices_update", devices: Array.from(connectedDevices.values()) });
  res.status(201).json({ ok: true, device });
});

app.post("/api/devices/ping", async (req, res) => {
  const { id } = req.body || {};
  const dev = connectedDevices.get(String(id || ""));
  if (!dev) {
    return res.status(404).json({ ok: false, error: "Device not found." });
  }
  try {
    let latencyMs = 0;
    if (dev.transport === "wifi") {
      const ep = dev.endpoint.replace(/\s*\(HTTP \d+\)$/, "").replace(/\s*\(ICMP\)$/, "").trim();
      if (ep.startsWith("ws://") || ep.startsWith("wss://")) {
        latencyMs = await probeWsEndpoint(ep);
      } else if (ep.startsWith("http://") || ep.startsWith("https://")) {
        const s = Date.now();
        await fetch(ep, { signal: AbortSignal.timeout(2500) });
        latencyMs = Math.max(1, Date.now() - s);
      } else if (ep.includes(":")) {
        const [host, p] = ep.split(":");
        latencyMs = await probeTcpPort(host, Number(p) || 80);
      } else {
        latencyMs = await pingHost(ep, 1400);
      }
    } else if (dev.transport === "windows-bt") {
      const probe = await probeWindowsBluetooth(dev.endpoint, dev.details?.includes("BLE") ? "BLE" : "Classic");
      if (!probe.ok || probe.status !== "Connected") {
        throw new Error(`Bluetooth status: ${probe.status || "Disconnected"}`);
      }
      latencyMs = probe.latencyMs;
    }
    dev.latencyMs = latencyMs;
    dev.lastPingAt = new Date().toISOString();
    dev.status = "CONNECTED";
    res.json({ ok: true, device: dev, latencyMs });
  } catch (err: any) {
    dev.status = "DISCONNECTED";
    res.status(502).json({ ok: false, error: err?.message || "Ping failed", device: dev });
  }
});

app.delete("/api/devices/:id", (req, res) => {
  const id = req.params.id;
  connectedDevices.delete(id);
  hardwareBots.delete(id);
  broadcastAllFleetClients({ type: "devices_update", devices: Array.from(connectedDevices.values()) });
  res.json({ ok: true });
});

app.get("/api/fleet/status", (_req, res) => {
  res.json({
    ...fleetState,
    hardwareBots: Array.from(hardwareBots.values()),
    ordersCount: fleetOrders.length,
  });
});

app.get("/api/orders", optionalFirebaseAuth, (req: AuthedRequest, res) => {
  if (req.query.mine === "true") {
    if (!req.authUser) {
      return res.status(401).json({ error: "Authentication required to filter personal orders." });
    }
    return res.json({ orders: fleetOrders.filter((o) => o.createdByUid === req.authUser!.uid) });
  }
  res.json({ orders: fleetOrders });
});

app.post("/api/orders", optionalFirebaseAuth, (req: AuthedRequest, res) => {
  const { robotId = "AUTO", pickupId, dropoffId, priority = 3, note = "", source = "mobile" } = req.body || {};
  if (!pickupId || !dropoffId) {
    return res.status(400).json({ error: "Both pickupId and dropoffId are required." });
  }
  const order = createAndDispatchOrder({
    robotId: String(robotId).slice(0, 32),
    pickupId: String(pickupId).slice(0, 50),
    dropoffId: String(dropoffId).slice(0, 50),
    priority,
    note,
    source: String(source).slice(0, 20),
    createdByUid: req.authUser?.uid || null,
    createdByEmail: req.authUser?.email || null,
  });
  res.status(201).json({ order });
});

app.post("/api/robots/:id/command", optionalFirebaseAuth, (req: AuthedRequest, res) => {
  const robotId = String(req.params.id || "").slice(0, 32);
  const { action, chargerId } = req.body || {};
  if (!action) {
    return res.status(400).json({ error: "action is required." });
  }
  const cmd = {
    type: "robot_command",
    robotId,
    action: String(action).slice(0, 40),
    chargerId: chargerId ? String(chargerId).slice(0, 40) : undefined,
    requestedByUid: req.authUser?.uid || null,
  };
  broadcastToSet(dashboardClients, cmd);
  for (const [botWs, botId] of botClients.entries()) {
    if (botId === robotId) sendWsJson(botWs, cmd);
  }
  res.json({ ok: true, ...cmd });
});

app.get("/mobile", (_req, res) => {
  const candidates = [
    path.join(process.cwd(), "mobile.html"),
    path.join(process.cwd(), "frontend", "dist", "mobile.html"),
    path.join(process.cwd(), "..", "frontend", "dist", "mobile.html"),
    path.join(process.cwd(), "frontend", "mobile.html"),
    path.join(process.cwd(), "..", "frontend", "mobile.html"),
  ];
  const mobilePath = candidates.find((p) => fs.existsSync(p));
  if (!mobilePath) {
    return res.status(404).json({
      error: "Mobile UI is hosted on the frontend service (Vercel).",
      path: "/mobile",
    });
  }
  res.sendFile(mobilePath);
});

fleetWss.on("connection", (ws: WebSocket, req) => {
  const url = new URL(req.url || "/fleet-ws", `http://${req.headers.host || "localhost"}`);
  const initRole = url.searchParams.get("role") || "mobile";
  const initBotId = url.searchParams.get("id") || "";
  const initToken = url.searchParams.get("token") || "";

  let clientRole = initRole;
  if (initRole === "dashboard") {
    dashboardClients.add(ws);
    fleetState.dashboardConnected = true;
  } else if (initRole === "bot" && initBotId) {
    botClients.set(ws, initBotId);
    hardwareBots.set(initBotId, { id: initBotId, lastSeen: Date.now(), telemetry: {} });
  } else {
    mobileClients.add(ws);
  }

  if (initToken) {
    verifyFirebaseIdToken(initToken)
      .then((user) => {
        wsAuthUsers.set(ws, user);
        sendWsJson(ws, { type: "auth_ack", ok: true, uid: user.uid, email: user.email });
      })
      .catch((err) => {
        sendWsJson(ws, { type: "auth_ack", ok: false, error: err?.message || "Invalid token" });
      });
  }

  sendWsJson(ws, { type: "init_state", fleetState, orders: fleetOrders });

  ws.on("message", async (raw: any) => {
    try {
      const msg = JSON.parse(raw.toString());

      if (msg.type === "auth" && typeof msg.token === "string") {
        try {
          const user = await verifyFirebaseIdToken(msg.token);
          wsAuthUsers.set(ws, user);
          sendWsJson(ws, { type: "auth_ack", ok: true, uid: user.uid, email: user.email });
        } catch (err: any) {
          sendWsJson(ws, { type: "auth_ack", ok: false, error: err?.message || "Invalid token" });
        }
        return;
      }

      if (msg.type === "register") {
        dashboardClients.delete(ws);
        mobileClients.delete(ws);
        botClients.delete(ws);
        clientRole = msg.role || "mobile";
        if (clientRole === "dashboard") {
          dashboardClients.add(ws);
          fleetState.dashboardConnected = true;
          broadcastToSet(mobileClients, { type: "fleet_update", fleetState });
        } else if (clientRole === "bot" && msg.robotId) {
          botClients.set(ws, msg.robotId);
          hardwareBots.set(msg.robotId, { id: msg.robotId, lastSeen: Date.now(), telemetry: msg.telemetry || {} });
        } else {
          mobileClients.add(ws);
        }
        sendWsJson(ws, { type: "init_state", fleetState, orders: fleetOrders });
        return;
      }

      if (msg.type === "fleet_snapshot" && msg.payload) {
        fleetState.updatedAt = new Date().toISOString();
        fleetState.simTime = msg.payload.simTime ?? fleetState.simTime;
        fleetState.totalDeliveries = msg.payload.totalDeliveries ?? fleetState.totalDeliveries;
        fleetState.totalDeconflictions = msg.payload.totalDeconflictions ?? fleetState.totalDeconflictions;
        fleetState.totalCollisions = msg.payload.totalCollisions ?? fleetState.totalCollisions;
        fleetState.dashboardConnected = dashboardClients.size > 0;
        if (Array.isArray(msg.payload.fleet)) fleetState.fleet = msg.payload.fleet;
        if (Array.isArray(msg.payload.stations)) fleetState.stations = msg.payload.stations;
        broadcastToSet(mobileClients, { type: "fleet_update", fleetState });
        return;
      }

      if (msg.type === "bot_telemetry" && msg.robotId) {
        hardwareBots.set(msg.robotId, { id: msg.robotId, lastSeen: Date.now(), telemetry: msg.payload || {} });
        broadcastAllFleetClients({ type: "hardware_bot_update", robotId: msg.robotId, payload: msg.payload || {} });
        return;
      }

      if (msg.type === "assign_order" && msg.payload) {
        const authed = wsAuthUsers.get(ws);
        const order = createAndDispatchOrder({
          robotId: msg.payload.robotId || "AUTO",
          pickupId: msg.payload.pickupId,
          pickupName: msg.payload.pickupName,
          dropoffId: msg.payload.dropoffId,
          dropoffName: msg.payload.dropoffName,
          priority: msg.payload.priority,
          note: msg.payload.note,
          source: msg.payload.source || "mobile",
          createdByUid: authed?.uid || null,
          createdByEmail: authed?.email || null,
        });
        sendWsJson(ws, { type: "order_ack", order });
        return;
      }

      if (msg.type === "order_status" && msg.orderId) {
        const ord = fleetOrders.find((o) => o.id === msg.orderId);
        if (ord) {
          if (msg.status) ord.status = msg.status;
          if (msg.assignedRobotId) ord.assignedRobotId = msg.assignedRobotId;
          ord.updatedAt = new Date().toISOString();
          broadcastAllFleetClients({ type: "orders_update", orders: fleetOrders });
        }
        return;
      }

      if (msg.type === "robot_command" && msg.robotId && msg.action) {
        broadcastToSet(dashboardClients, msg);
        for (const [botWs, botId] of botClients.entries()) {
          if (botId === msg.robotId) sendWsJson(botWs, msg);
        }
      }
    } catch (err) {
      console.error("Fleet WS message error:", err);
    }
  });

  ws.on("close", () => {
    dashboardClients.delete(ws);
    mobileClients.delete(ws);
    wsAuthUsers.delete(ws);
    const botId = botClients.get(ws);
    if (botId) {
      botClients.delete(ws);
    }
    fleetState.dashboardConnected = dashboardClients.size > 0;
    if (clientRole === "dashboard") {
      broadcastToSet(mobileClients, { type: "fleet_update", fleetState });
    }
  });
});

// --- ECLIPSE ZENOH KEY-EXPRESSION P2P ROUTER (/zenoh-ws + /api/zenoh/*) ---
interface ZenohRetainedSample {
  keyExpr: string;
  payload: unknown;
  encoding: string;
  timestamp: number;
  senderId: string;
}

function matchZenohKeyExpr(keyExpr: string, pattern: string): boolean {
  if (keyExpr === pattern || pattern === "**") return true;
  const keyChunks = keyExpr.split("/").filter(Boolean);
  const patChunks = pattern.split("/").filter(Boolean);
  const memo = new Map<string, boolean>();

  const match = (ki: number, pi: number): boolean => {
    const mKey = `${ki}:${pi}`;
    const cached = memo.get(mKey);
    if (cached !== undefined) return cached;
    let res = false;
    if (ki === keyChunks.length && pi === patChunks.length) {
      res = true;
    } else if (pi < patChunks.length && patChunks[pi] === "**") {
      res = match(ki, pi + 1) || (ki < keyChunks.length && match(ki + 1, pi));
    } else if (ki < keyChunks.length && pi < patChunks.length) {
      if (patChunks[pi] === "*" || patChunks[pi] === keyChunks[ki]) {
        res = match(ki + 1, pi + 1);
      }
    }
    memo.set(mKey, res);
    return res;
  };
  return match(0, 0);
}

const zenohWss = new WebSocketServer({ noServer: true });
const zenohPeers = new Map<WebSocket, { peerId: string; subscriptions: Set<string> }>();
const zenohStore = new Map<string, ZenohRetainedSample>();
let zenohTotalMessages = 0;

function publishZenohSample(sample: ZenohRetainedSample, excludeWs?: WebSocket) {
  zenohStore.set(sample.keyExpr, sample);
  if (zenohStore.size > 300) {
    const oldestKey = zenohStore.keys().next().value;
    if (oldestKey) zenohStore.delete(oldestKey);
  }
  zenohTotalMessages++;

  const frame = JSON.stringify({
    op: "sample",
    keyExpr: sample.keyExpr,
    payload: sample.payload,
    encoding: sample.encoding,
    timestamp: sample.timestamp,
    senderId: sample.senderId,
  });

  for (const [peerWs, meta] of zenohPeers.entries()) {
    if (peerWs === excludeWs || peerWs.readyState !== WebSocket.OPEN) continue;
    for (const pat of meta.subscriptions) {
      if (matchZenohKeyExpr(sample.keyExpr, pat)) {
        peerWs.send(frame);
        break;
      }
    }
  }
}

zenohWss.on("connection", (ws: WebSocket, req) => {
  const url = new URL(req.url || "/zenoh-ws", `http://${req.headers.host || "localhost"}`);
  const peerId = String(url.searchParams.get("peer") || `zpeer-${Math.random().toString(36).slice(2, 8)}`).slice(0, 48);
  zenohPeers.set(ws, { peerId, subscriptions: new Set() });

  sendWsJson(ws, {
    op: "welcome",
    protocol: "eclipse-zenoh-ws-bridge/1.0",
    peerId,
    routerPeers: zenohPeers.size,
  });

  ws.on("message", (raw: any) => {
    try {
      const msg = JSON.parse(raw.toString());
      const meta = zenohPeers.get(ws);
      if (!meta) return;

      if (msg.op === "subscribe" && typeof msg.keyExpr === "string" && msg.keyExpr.length <= 160) {
        meta.subscriptions.add(msg.keyExpr);
        return;
      }
      if (msg.op === "unsubscribe" && typeof msg.keyExpr === "string") {
        meta.subscriptions.delete(msg.keyExpr);
        return;
      }
      if (msg.op === "put" && typeof msg.keyExpr === "string" && msg.keyExpr.length <= 160) {
        const sample: ZenohRetainedSample = {
          keyExpr: msg.keyExpr,
          payload: msg.payload,
          encoding: String(msg.encoding || "application/json").slice(0, 64),
          timestamp: typeof msg.timestamp === "number" ? msg.timestamp : Date.now(),
          senderId: String(msg.senderId || meta.peerId).slice(0, 48),
        };
        publishZenohSample(sample, ws);
        return;
      }
      if (msg.op === "get" && typeof msg.selector === "string" && msg.selector.length <= 160) {
        const matches: ZenohRetainedSample[] = [];
        for (const [k, sample] of zenohStore.entries()) {
          if (matchZenohKeyExpr(k, msg.selector)) {
            matches.push(sample);
          }
        }
        sendWsJson(ws, { op: "reply", requestId: msg.requestId || null, selector: msg.selector, samples: matches });
      }
    } catch {
      // Ignore malformed Zenoh frames
    }
  });

  ws.on("close", () => {
    zenohPeers.delete(ws);
  });
});

app.get("/api/zenoh/status", (_req, res) => {
  res.json({
    ok: true,
    protocol: "eclipse-zenoh-ws-bridge/1.0",
    wsEndpoint: "/zenoh-ws",
    connectedPeers: zenohPeers.size,
    retainedKeys: zenohStore.size,
    totalMessagesRouted: zenohTotalMessages,
    keyExprs: Array.from(zenohStore.keys()).slice(0, 50),
  });
});

app.get("/api/zenoh/query", (req, res) => {
  const selector = String(req.query.selector || "edgefleet/**").slice(0, 160);
  const samples: ZenohRetainedSample[] = [];
  for (const [k, sample] of zenohStore.entries()) {
    if (matchZenohKeyExpr(k, selector)) {
      samples.push(sample);
    }
  }
  res.json({ ok: true, selector, count: samples.length, samples });
});

app.put("/api/zenoh/put", (req, res) => {
  const keyExpr = String(req.body?.keyExpr || "").trim().slice(0, 160);
  if (!keyExpr) {
    return res.status(400).json({ error: "keyExpr is required." });
  }
  const sample: ZenohRetainedSample = {
    keyExpr,
    payload: req.body?.payload ?? null,
    encoding: String(req.body?.encoding || "application/json").slice(0, 64),
    timestamp: Date.now(),
    senderId: String(req.body?.senderId || "rest-bridge").slice(0, 48),
  };
  publishZenohSample(sample);
  res.json({ ok: true, sample });
});

// WebSocket for gemini-3.8-live
const wss = new WebSocketServer({ noServer: true });

server.on("upgrade", (req, socket, head) => {
  const pathname = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`).pathname;
  if (pathname === "/live") {
    wss.handleUpgrade(req, socket, head, (ws) => {
      wss.emit("connection", ws, req);
    });
  } else if (pathname === "/fleet-ws") {
    fleetWss.handleUpgrade(req, socket, head, (ws) => {
      fleetWss.emit("connection", ws, req);
    });
  } else if (pathname === "/zenoh-ws") {
    zenohWss.handleUpgrade(req, socket, head, (ws) => {
      zenohWss.emit("connection", ws, req);
    });
  }
});

wss.on("connection", async (clientWs: WebSocket) => {
  console.log("Client connected to /live WebSocket");
  let liveSession: any = null;

  try {
    const ai = getGenAI();
    liveSession = await ai.live.connect({
      model: "gemini-3.8-live",
      config: {
        responseModalities: [Modality.AUDIO],
        speechConfig: {
          voiceConfig: { prebuiltVoiceConfig: { voiceName: "Zephyr" } },
        },
        systemInstruction:
          "You are an edge warehouse dispatcher communicating verbally via radio with the autonomous mobile robot fleet. " +
          "Keep vocal responses brief, military-clear, and professional.",
      },
      callbacks: {
        onmessage: (message: any) => {
          const audio = message.serverContent?.modelTurn?.parts?.[0]?.inlineData?.data;
          if (audio && clientWs.readyState === WebSocket.OPEN) {
            clientWs.send(JSON.stringify({ audio }));
          }
          if (message.serverContent?.interrupted && clientWs.readyState === WebSocket.OPEN) {
            clientWs.send(JSON.stringify({ interrupted: true }));
          }
        },
      },
    });

    clientWs.on("message", (raw: any) => {
      try {
        const parsed = JSON.parse(raw.toString());
        if (parsed.audio && liveSession) {
          liveSession.sendRealtimeInput({
            audio: { data: parsed.audio, mimeType: "audio/pcm;rate=16000" },
          });
        }
      } catch (err) {
        console.error("Live input parse error:", err);
      }
    });

    clientWs.on("close", () => {
      try {
        if (liveSession) liveSession.close();
      } catch (_) {}
    });
  } catch (err: any) {
    console.error("Failed to connect to Live API:", err);
    if (clientWs.readyState === WebSocket.OPEN) {
      clientWs.send(JSON.stringify({ error: err.message || "Live API connection failed." }));
    }
  }
});

// Keepalive ping for cloud proxies (Render) so /fleet-ws, /zenoh-ws, and /live stay open
setInterval(() => {
  for (const ws of [...dashboardClients, ...mobileClients, ...botClients.keys(), ...zenohPeers.keys()]) {
    if (ws.readyState === WebSocket.OPEN) {
      ws.ping();
    }
  }
  for (const ws of wss.clients) {
    if (ws.readyState === WebSocket.OPEN) {
      ws.ping();
    }
  }
}, 25000);

// Standalone Backend API & WebSocket server (serves optional built frontend if present)
async function start() {
  const candidateDistPaths = [
    path.join(process.cwd(), "dist"),
    path.join(process.cwd(), "..", "frontend", "dist"),
    path.join(process.cwd(), "frontend", "dist"),
  ];
  const staticDist = candidateDistPaths.find((d) => fs.existsSync(path.join(d, "index.html")));

  if (process.env.SERVE_STATIC_FRONTEND !== "false" && staticDist) {
    app.use(express.static(staticDist));
    app.get("*", (_req, res) => {
      res.sendFile(path.join(staticDist, "index.html"));
    });
  } else {
    app.get("/", (_req, res) => {
      res.json({
        status: "ok",
        service: "EdgeFleet AI Backend",
        wsEndpoints: ["/fleet-ws", "/zenoh-ws", "/live"],
        apiEndpoints: ["/api/health", "/api/orders", "/api/fleet/status", "/api/zenoh/status", "/api/zenoh/query", "/api/devices", "/api/network-info"],
      });
    });
  }

  server.listen(PORT, "0.0.0.0", () => {
    console.log(`Autonomous Mobile Robot Server running on port ${PORT}`);
  });
}

start();
