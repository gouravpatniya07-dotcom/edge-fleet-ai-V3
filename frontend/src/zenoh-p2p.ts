// Eclipse Zenoh P2P Communication Session & Key-Expression Router Bridge
// Implements Zenoh key-expression pub/sub/queryable semantics:
//   - Local P2P AMR mesh (in-session zero-latency Zenoh bus)
//   - Built-in Backend Zenoh WebSocket Router (/zenoh-ws) for cross-client / mobile / bot sync
//   - Optional External Eclipse Zenoh Router (zenohd REST / WebSocket bridge) with safe fallback

import { wsUrl } from './backend-config';

export interface ZenohSample<T = any> {
  keyExpr: string;
  payload: T;
  encoding: string;
  timestamp: number;
  senderId: string;
  source: 'local-p2p' | 'zenoh-router' | 'external-zenohd';
}

export type ZenohSubscriberCallback<T = any> = (sample: ZenohSample<T>) => void;
export type ZenohQueryableHandler<T = any> = (selector: string) => T | Promise<T>;

export type ZenohTransportMode = 'LOCAL_MESH' | 'BACKEND_ZENOH_ROUTER' | 'EXTERNAL_ZENOHD';

export interface ZenohSessionStats {
  mode: ZenohTransportMode;
  routerUrl: string;
  routerConnected: boolean;
  externalRouterUrl: string;
  externalConnected: boolean;
  publishers: number;
  subscribers: number;
  queryables: number;
  messagesPublished: number;
  messagesDelivered: number;
  msgsPerSec: number;
  activeKeyExprs: string[];
  recentSamples: Array<{ keyExpr: string; senderId: string; timestamp: number; source: string }>;
}

/**
 * Eclipse Zenoh Key Expression matcher supporting:
 *  - Exact chunks: edgefleet/amr/AMR-01/horizon
 *  - Single-chunk wildcard: * (matches one chunk)
 *  - Multi-chunk wildcard: ** (matches zero or more chunks)
 */
export function matchZenohKeyExpr(keyExpr: string, pattern: string): boolean {
  if (keyExpr === pattern) return true;
  if (pattern === '**') return true;

  const keyChunks = keyExpr.split('/').filter(Boolean);
  const patChunks = pattern.split('/').filter(Boolean);

  const memo = new Map<string, boolean>();

  const match = (ki: number, pi: number): boolean => {
    const mKey = `${ki}:${pi}`;
    const cached = memo.get(mKey);
    if (cached !== undefined) return cached;

    let res = false;
    if (ki === keyChunks.length && pi === patChunks.length) {
      res = true;
    } else if (pi < patChunks.length && patChunks[pi] === '**') {
      // ** matches zero chunks OR consumes one chunk and continues
      res = match(ki, pi + 1) || (ki < keyChunks.length && match(ki + 1, pi));
    } else if (ki < keyChunks.length && pi < patChunks.length) {
      if (patChunks[pi] === '*' || patChunks[pi] === keyChunks[ki]) {
        res = match(ki + 1, pi + 1);
      }
    }

    memo.set(mKey, res);
    return res;
  };

  return match(0, 0);
}

interface SubscriberEntry {
  id: string;
  keyExpr: string;
  callback: ZenohSubscriberCallback;
}

interface QueryableEntry {
  id: string;
  keyExpr: string;
  handler: ZenohQueryableHandler;
}

const STORAGE_KEY_EXT_ZENOH = 'edgefleet_external_zenohd_url';

export class ZenohFleetSession {
  private readonly sessionId: string;
  private subscribers = new Map<string, SubscriberEntry>();
  private queryables = new Map<string, QueryableEntry>();
  private publishers = new Set<string>();
  private latestSamples = new Map<string, ZenohSample>();

  private backendWs: WebSocket | null = null;
  private backendConnected = false;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;

  private externalUrl = '';
  private externalWs: WebSocket | null = null;
  private externalConnected = false;

  private messagesPublished = 0;
  private messagesDelivered = 0;
  private msgsInWindow = 0;
  private msgsPerSec = 0;
  private recentSamples: Array<{ keyExpr: string; senderId: string; timestamp: number; source: string }> = [];
  private lastRemoteRelayTime = new Map<string, number>();
  private subCounter = 1;

  constructor() {
    this.sessionId = `znode-${Math.random().toString(36).slice(2, 8)}`;

    if (typeof window !== 'undefined') {
      try {
        const saved = localStorage.getItem(STORAGE_KEY_EXT_ZENOH) || '';
        if (saved && /^(wss?|https?):\/\//i.test(saved)) {
          this.externalUrl = saved.trim().replace(/\/+$/, '');
        }
      } catch {
        // Ignore storage restrictions
      }

      setInterval(() => {
        this.msgsPerSec = this.msgsInWindow;
        this.msgsInWindow = 0;
      }, 1000);
    }
  }

  public connect(): void {
    if (typeof window === 'undefined') return;
    this.connectBackendRouter();
    if (this.externalUrl) {
      this.connectExternalRouter(this.externalUrl);
    }
  }

  private connectBackendRouter(): void {
    if (this.backendWs && (this.backendWs.readyState === WebSocket.OPEN || this.backendWs.readyState === WebSocket.CONNECTING)) {
      return;
    }
    try {
      const target = wsUrl(`/zenoh-ws?peer=${encodeURIComponent(this.sessionId)}`);
      const ws = new WebSocket(target);
      this.backendWs = ws;

      ws.onopen = () => {
        this.backendConnected = true;
        // Re-register all active Zenoh key expression subscriptions with the router
        for (const sub of this.subscribers.values()) {
          this.sendJsonSafe(ws, { op: 'subscribe', keyExpr: sub.keyExpr });
        }
      };

      ws.onmessage = (event) => {
        try {
          const msg = JSON.parse(String(event.data || '{}'));
          if (msg.op === 'sample' && typeof msg.keyExpr === 'string') {
            if (msg.senderId === this.sessionId) return; // Prevent echo loop
            const sample: ZenohSample = {
              keyExpr: msg.keyExpr,
              payload: msg.payload,
              encoding: msg.encoding || 'application/json',
              timestamp: msg.timestamp || Date.now(),
              senderId: msg.senderId || 'remote-peer',
              source: 'zenoh-router',
            };
            this.deliverLocally(sample);
          }
        } catch {
          // Ignore malformed router frames
        }
      };

      ws.onclose = () => {
        this.backendConnected = false;
        this.backendWs = null;
        if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
        this.reconnectTimer = setTimeout(() => this.connectBackendRouter(), 4000);
      };

      ws.onerror = () => {
        // Silently degrade to local in-memory P2P Zenoh mesh
        this.backendConnected = false;
      };
    } catch {
      this.backendConnected = false;
    }
  }

  public setExternalRouterUrl(rawUrl: string): { ok: boolean; message: string } {
    const clean = rawUrl.trim().replace(/\/+$/, '');
    this.disconnectExternalRouter();

    if (!clean) {
      this.externalUrl = '';
      try {
        localStorage.removeItem(STORAGE_KEY_EXT_ZENOH);
      } catch {
        // ignore
      }
      return { ok: true, message: 'Switched back to built-in Zenoh Router (/zenoh-ws).' };
    }

    if (!/^(wss?|https?):\/\//i.test(clean)) {
      return { ok: false, message: 'Router URL must start with ws://, wss://, http://, or https://' };
    }

    this.externalUrl = clean;
    try {
      localStorage.setItem(STORAGE_KEY_EXT_ZENOH, clean);
    } catch {
      // ignore
    }

    this.connectExternalRouter(clean);
    return { ok: true, message: `Connecting to external Eclipse Zenoh router (${clean})...` };
  }

  private disconnectExternalRouter(): void {
    this.externalConnected = false;
    if (this.externalWs) {
      try {
        this.externalWs.close();
      } catch {
        // ignore
      }
      this.externalWs = null;
    }
  }

  private connectExternalRouter(url: string): void {
    // Support both zenoh-plugin-remote-api (ws://) and zenoh-plugin-webserver (http://)
    if (/^wss?:\/\//i.test(url)) {
      try {
        const ws = new WebSocket(url);
        this.externalWs = ws;
        ws.onopen = () => {
          this.externalConnected = true;
          for (const sub of this.subscribers.values()) {
            this.sendJsonSafe(ws, { op: 'subscribe', keyExpr: sub.keyExpr });
          }
        };
        ws.onmessage = (event) => {
          try {
            const msg = JSON.parse(String(event.data || '{}'));
            const keyExpr = msg.keyExpr || msg.key;
            if (typeof keyExpr === 'string' && msg.senderId !== this.sessionId) {
              this.deliverLocally({
                keyExpr,
                payload: msg.payload ?? msg.value,
                encoding: msg.encoding || 'application/json',
                timestamp: msg.timestamp || Date.now(),
                senderId: msg.senderId || 'external-zenohd',
                source: 'external-zenohd',
              });
            }
          } catch {
            // ignore
          }
        };
        ws.onclose = () => {
          this.externalConnected = false;
        };
        ws.onerror = () => {
          this.externalConnected = false;
        };
      } catch {
        this.externalConnected = false;
      }
    } else if (/^https?:\/\//i.test(url)) {
      // Probe zenoh-plugin-webserver REST endpoint gracefully
      fetch(`${url}/@/local/router`, { method: 'GET', mode: 'cors' })
        .then((res) => {
          this.externalConnected = res.ok;
        })
        .catch(() => {
          this.externalConnected = false;
        });
    }
  }

  private sendJsonSafe(ws: WebSocket | null, data: unknown): void {
    if (ws && ws.readyState === WebSocket.OPEN) {
      try {
        ws.send(JSON.stringify(data));
      } catch {
        // ignore
      }
    }
  }

  public declarePublisher(keyExpr: string): {
    keyExpr: string;
    put: <T = any>(payload: T, options?: { relayToRouter?: boolean; encoding?: string }) => void;
    undeclare: () => void;
  } {
    this.publishers.add(keyExpr);
    return {
      keyExpr,
      put: <T = any>(payload: T, options?: { relayToRouter?: boolean; encoding?: string }) => {
        this.put(keyExpr, payload, options);
      },
      undeclare: () => {
        this.publishers.delete(keyExpr);
      },
    };
  }

  public declareSubscriber<T = any>(keyExpr: string, callback: ZenohSubscriberCallback<T>): () => void {
    const id = `sub-${this.subCounter++}`;
    this.subscribers.set(id, { id, keyExpr, callback: callback as ZenohSubscriberCallback });

    if (this.backendConnected) {
      this.sendJsonSafe(this.backendWs, { op: 'subscribe', keyExpr });
    }
    if (this.externalConnected && this.externalWs) {
      this.sendJsonSafe(this.externalWs, { op: 'subscribe', keyExpr });
    }

    return () => {
      this.subscribers.delete(id);
    };
  }

  public declareQueryable<T = any>(keyExpr: string, handler: ZenohQueryableHandler<T>): () => void {
    const id = `qry-${this.subCounter++}`;
    this.queryables.set(id, { id, keyExpr, handler });
    return () => {
      this.queryables.delete(id);
    };
  }

  public put<T = any>(
    keyExpr: string,
    payload: T,
    options?: { relayToRouter?: boolean; encoding?: string; senderId?: string }
  ): void {
    const now = Date.now();
    const senderId = options?.senderId || this.sessionId;
    const sample: ZenohSample<T> = {
      keyExpr,
      payload,
      encoding: options?.encoding || 'application/json',
      timestamp: now,
      senderId,
      source: 'local-p2p',
    };

    this.messagesPublished++;
    this.msgsInWindow++;
    this.deliverLocally(sample);

    // Relay to network Zenoh router (throttled per keyExpr to keep bandwidth crisp)
    const shouldRelay = options?.relayToRouter !== false;
    if (shouldRelay) {
      const lastRelay = this.lastRemoteRelayTime.get(keyExpr) || 0;
      if (now - lastRelay >= 200) {
        this.lastRemoteRelayTime.set(keyExpr, now);
        if (this.backendConnected) {
          this.sendJsonSafe(this.backendWs, {
            op: 'put',
            keyExpr,
            payload,
            encoding: sample.encoding,
            timestamp: now,
            senderId: this.sessionId,
          });
        }
        if (this.externalConnected) {
          if (this.externalWs && this.externalWs.readyState === WebSocket.OPEN) {
            this.sendJsonSafe(this.externalWs, {
              op: 'put',
              keyExpr,
              payload,
              encoding: sample.encoding,
              timestamp: now,
              senderId: this.sessionId,
            });
          } else if (/^https?:\/\//i.test(this.externalUrl)) {
            // zenoh-plugin-webserver REST PUT
            fetch(`${this.externalUrl}/${keyExpr.replace(/^\/+/, '')}`, {
              method: 'PUT',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify(payload),
            }).catch(() => {});
          }
        }
      }
    }
  }

  public async get<T = any>(selector: string): Promise<Array<ZenohSample<T>>> {
    const results: Array<ZenohSample<T>> = [];

    // 1. Check local retained samples
    for (const [k, sample] of this.latestSamples.entries()) {
      if (matchZenohKeyExpr(k, selector)) {
        results.push(sample as ZenohSample<T>);
      }
    }

    // 2. Check registered local queryables
    for (const q of this.queryables.values()) {
      if (matchZenohKeyExpr(q.keyExpr, selector) || matchZenohKeyExpr(selector, q.keyExpr)) {
        try {
          const val = await q.handler(selector);
          results.push({
            keyExpr: q.keyExpr,
            payload: val,
            encoding: 'application/json',
            timestamp: Date.now(),
            senderId: this.sessionId,
            source: 'local-p2p',
          });
        } catch {
          // ignore
        }
      }
    }

    return results;
  }

  public getLatest<T = any>(selector: string): Array<ZenohSample<T>> {
    const results: Array<ZenohSample<T>> = [];
    for (const [k, sample] of this.latestSamples.entries()) {
      if (matchZenohKeyExpr(k, selector)) {
        results.push(sample as ZenohSample<T>);
      }
    }
    return results;
  }

  private deliverLocally(sample: ZenohSample): void {
    this.latestSamples.set(sample.keyExpr, sample);

    this.recentSamples.unshift({
      keyExpr: sample.keyExpr,
      senderId: sample.senderId,
      timestamp: sample.timestamp,
      source: sample.source,
    });
    if (this.recentSamples.length > 16) {
      this.recentSamples.length = 16;
    }

    for (const sub of this.subscribers.values()) {
      if (matchZenohKeyExpr(sample.keyExpr, sub.keyExpr)) {
        this.messagesDelivered++;
        try {
          sub.callback(sample);
        } catch {
          // Keep bus resilient to subscriber errors
        }
      }
    }
  }

  public getStats(): ZenohSessionStats {
    const mode: ZenohTransportMode = this.externalConnected
      ? 'EXTERNAL_ZENOHD'
      : this.backendConnected
        ? 'BACKEND_ZENOH_ROUTER'
        : 'LOCAL_MESH';

    return {
      mode,
      routerUrl: this.externalConnected ? this.externalUrl : wsUrl('/zenoh-ws'),
      routerConnected: this.backendConnected,
      externalRouterUrl: this.externalUrl,
      externalConnected: this.externalConnected,
      publishers: this.publishers.size,
      subscribers: this.subscribers.size,
      queryables: this.queryables.size,
      messagesPublished: this.messagesPublished,
      messagesDelivered: this.messagesDelivered,
      msgsPerSec: this.msgsPerSec,
      activeKeyExprs: Array.from(this.latestSamples.keys()).slice(0, 24),
      recentSamples: this.recentSamples.slice(0, 8),
    };
  }
}

export const zenohSession = new ZenohFleetSession();

if (typeof window !== 'undefined') {
  (window as any).__ZENOH_P2P__ = zenohSession;
  (window as any).__ZENOH_MATCH__ = matchZenohKeyExpr;
}

export default zenohSession;
