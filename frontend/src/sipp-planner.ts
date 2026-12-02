// SIPP (Safe Interval Path Planning) engine for EdgeFleet AI
// Computes time-optimal, collision-free shortest paths over a 2D occupancy grid
// using safe time intervals derived from higher-priority peers' Zenoh trajectories.

export interface SafeInterval {
  start: number;
  end: number;
}

export interface SippWaypoint {
  c: number;
  r: number;
  x: number;
  y: number;
  t: number; // Scheduled arrival time (simTime seconds)
  waitDuration: number; // Planned SIPP wait duration at predecessor before entering
}

export interface PeerTrajectoryInput {
  robotId: string;
  priority: number;
  rank: number;
  state?: string;
  x: number;
  y: number;
  speed: number;
  simTime: number;
  path: Array<{ c?: number; r?: number; x: number; y: number; t?: number }>;
  pathIndex?: number;
  predictedHorizon?: Array<{ x: number; y: number; t: number }>;
}

export interface SippSolveOptions {
  grid: Uint8Array;
  gridCols: number;
  gridRows: number;
  cellSize: number;
  startCol: number;
  startRow: number;
  targetCol: number;
  targetRow: number;
  nowTime: number;
  robotSpeed: number;
  robotId: string;
  robotRank: number;
  safetyRadius?: number;
  safetyBufferSec?: number;
  horizonLimitSec?: number;
  avoidDynamicIndices?: Set<number> | null;
  peerTrajectories?: PeerTrajectoryInput[];
  maxIterations?: number;
}

export interface SippSolveResult {
  path: SippWaypoint[];
  algorithm: 'SIPP' | 'A*_FALLBACK';
  solveMs: number;
  intervalsEvaluated: number;
  waitActions: number;
  reservationsCount: number;
}

interface EdgeConstraint {
  fromCell: number;
  toCell: number;
  tStart: number;
  tEnd: number;
}

interface HeapNode {
  stateKey: string;
  cellIdx: number;
  c: number;
  r: number;
  intervalIdx: number;
  g: number; // earliest arrival time
  f: number; // g + h
}

class MinHeap {
  private data: HeapNode[] = [];

  get size(): number {
    return this.data.length;
  }

  push(node: HeapNode): void {
    this.data.push(node);
    this.bubbleUp(this.data.length - 1);
  }

  pop(): HeapNode | undefined {
    if (this.data.length === 0) return undefined;
    const top = this.data[0];
    const last = this.data.pop()!;
    if (this.data.length > 0) {
      this.data[0] = last;
      this.sinkDown(0);
    }
    return top;
  }

  private bubbleUp(idx: number): void {
    while (idx > 0) {
      const parent = (idx - 1) >> 1;
      if (this.data[idx].f >= this.data[parent].f) break;
      const tmp = this.data[idx];
      this.data[idx] = this.data[parent];
      this.data[parent] = tmp;
      idx = parent;
    }
  }

  private sinkDown(idx: number): void {
    const len = this.data.length;
    while (true) {
      const left = (idx << 1) + 1;
      const right = left + 1;
      let smallest = idx;
      if (left < len && this.data[left].f < this.data[smallest].f) smallest = left;
      if (right < len && this.data[right].f < this.data[smallest].f) smallest = right;
      if (smallest === idx) break;
      const tmp = this.data[idx];
      this.data[idx] = this.data[smallest];
      this.data[smallest] = tmp;
      idx = smallest;
    }
  }
}

const NEIGHBORS = [
  { dc: 1, dr: 0, cost: 1.0 },
  { dc: -1, dr: 0, cost: 1.0 },
  { dc: 0, dr: 1, cost: 1.0 },
  { dc: 0, dr: -1, cost: 1.0 },
  { dc: 1, dr: 1, cost: 1.41421356 },
  { dc: -1, dr: 1, cost: 1.41421356 },
  { dc: 1, dr: -1, cost: 1.41421356 },
  { dc: -1, dr: -1, cost: 1.41421356 },
];

export interface SippStats {
  totalSolves: number;
  sippSolves: number;
  fallbackSolves: number;
  totalWaitActions: number;
  lastSolveMs: number;
  avgSolveMs: number;
  lastIntervalsEvaluated: number;
  lastReservationsCount: number;
  lastAlgorithm: 'SIPP' | 'A*_FALLBACK';
}

const stats: SippStats = {
  totalSolves: 0,
  sippSolves: 0,
  fallbackSolves: 0,
  totalWaitActions: 0,
  lastSolveMs: 0,
  avgSolveMs: 0,
  lastIntervalsEvaluated: 0,
  lastReservationsCount: 0,
  lastAlgorithm: 'SIPP',
};

function mergeBusyIntervals(intervals: SafeInterval[]): SafeInterval[] {
  if (intervals.length <= 1) return intervals;
  intervals.sort((a, b) => a.start - b.start);
  const merged: SafeInterval[] = [intervals[0]];
  for (let i = 1; i < intervals.length; i++) {
    const prev = merged[merged.length - 1];
    const curr = intervals[i];
    if (curr.start <= prev.end + 1e-4) {
      if (curr.end > prev.end) prev.end = curr.end;
    } else {
      merged.push({ start: curr.start, end: curr.end });
    }
  }
  return merged;
}

function buildSafeIntervalsFromBusy(busy: SafeInterval[], nowTime: number): SafeInterval[] {
  if (busy.length === 0) {
    return [{ start: nowTime, end: Number.POSITIVE_INFINITY }];
  }
  const merged = mergeBusyIntervals(busy);
  const safe: SafeInterval[] = [];
  let cursor = nowTime;

  for (const block of merged) {
    if (block.end <= cursor) continue;
    if (block.start > cursor + 0.02) {
      safe.push({ start: cursor, end: block.start });
    }
    if (block.end > cursor) {
      cursor = block.end;
    }
  }
  safe.push({ start: cursor, end: Number.POSITIVE_INFINITY });
  return safe;
}

function buildDynamicReservations(
  opts: SippSolveOptions
): {
  busyMap: Map<number, SafeInterval[]>;
  edgeConstraints: Map<string, EdgeConstraint[]>;
  reservationsCount: number;
} {
  const {
    gridCols,
    gridRows,
    cellSize,
    nowTime,
    robotId,
    robotRank,
    peerTrajectories = [],
    safetyRadius = 26,
    safetyBufferSec = 1.0,
    horizonLimitSec = 12.0,
  } = opts;

  const busyMap = new Map<number, SafeInterval[]>();
  const edgeConstraints = new Map<string, EdgeConstraint[]>();
  let reservationsCount = 0;

  const footprintClearance = Math.max(cellSize * 1.05, safetyRadius * 1.15);

  const addBusy = (c: number, r: number, tStart: number, tEnd: number) => {
    if (c < 1 || c >= gridCols - 1 || r < 1 || r >= gridRows - 1) return;
    if (tEnd < nowTime || tStart > nowTime + horizonLimitSec) return;
    const idx = r * gridCols + c;
    let list = busyMap.get(idx);
    if (!list) {
      list = [];
      busyMap.set(idx, list);
    }
    list.push({ start: Math.max(nowTime, tStart), end: tEnd });
    reservationsCount++;
  };

  // Reserve the cell containing (px, py) PLUS any neighboring cell within chassis footprint clearance
  const addBusyFootprint = (px: number, py: number, tStart: number, tEnd: number) => {
    const centerC = Math.floor(px / cellSize);
    const centerR = Math.floor(py / cellSize);
    addBusy(centerC, centerR, tStart, tEnd);

    for (let dr = -1; dr <= 1; dr++) {
      for (let dc = -1; dc <= 1; dc++) {
        if (dc === 0 && dr === 0) continue;
        const nc = centerC + dc;
        const nr = centerR + dr;
        const cx = nc * cellSize + cellSize / 2;
        const cy = nr * cellSize + cellSize / 2;
        if (Math.hypot(cx - px, cy - py) <= footprintClearance) {
          addBusy(nc, nr, tStart, tEnd);
        }
      }
    }
  };

  const addEdge = (fromCell: number, toCell: number, tStart: number, tEnd: number) => {
    if (fromCell === toCell) return;
    const key = `${fromCell}->${toCell}`;
    let list = edgeConstraints.get(key);
    if (!list) {
      list = [];
      edgeConstraints.set(key, list);
    }
    list.push({ fromCell, toCell, tStart, tEnd });
  };

  for (const peer of peerTrajectories) {
    if (!peer || peer.robotId === robotId) continue;

    const isStationaryPeer =
      peer.state === 'CHARGING' ||
      peer.state === 'BLOCKED' ||
      peer.state === 'YIELDING' ||
      (typeof peer.speed === 'number' && peer.speed < 6 && (!peer.path || peer.path.length === 0));

    // Reserve stationary/charging/yielding peers' physical cell without sealing adjacent open lanes
    if (isStationaryPeer) {
      const pc = Math.floor(peer.x / cellSize);
      const pr = Math.floor(peer.y / cellSize);
      addBusy(pc, pr, nowTime, nowTime + Math.min(horizonLimitSec, 3.2));
      continue;
    }

    // Reserve ANY moving peer's immediate presence (next 1.3s) AND near-term path (next 2.8s)
    // so even a high-priority AMR routes around an already-congested narrow aisle instead of causing a pileup
    addBusyFootprint(peer.x, peer.y, nowTime, nowTime + Math.min(1.3, safetyBufferSec + 0.3));
    const peerHorizonCap = peer.rank > robotRank ? horizonLimitSec : Math.min(horizonLimitSec, 2.8);

    // Build chronological sample points from either time-stamped path or predictedHorizon
    const samples: Array<{ x: number; y: number; t: number }> = [];
    const baseTime = typeof peer.simTime === 'number' ? peer.simTime : nowTime;

    if (peer.predictedHorizon && peer.predictedHorizon.length > 1) {
      for (const h of peer.predictedHorizon) {
        if (baseTime + h.t - nowTime > peerHorizonCap) break;
        samples.push({ x: h.x, y: h.y, t: baseTime + h.t });
      }
    } else if (peer.path && peer.path.length > 0) {
      const startIdx = Math.max(0, peer.pathIndex || 0);
      const speed = Math.max(30, peer.speed || 65);
      let tCursor = baseTime;
      let prevX = peer.x;
      let prevY = peer.y;
      samples.push({ x: prevX, y: prevY, t: tCursor });

      for (let i = startIdx; i < peer.path.length; i++) {
        const wp = peer.path[i];
        const segDist = Math.hypot(wp.x - prevX, wp.y - prevY);
        const arrival = typeof wp.t === 'number' && wp.t >= tCursor ? wp.t : tCursor + segDist / speed;
        samples.push({ x: wp.x, y: wp.y, t: arrival });
        prevX = wp.x;
        prevY = wp.y;
        tCursor = arrival;
        if (tCursor - nowTime > peerHorizonCap) break;
      }
    }

    if (samples.length === 0) continue;

    // Sample densely along peer segments to stamp occupied grid cells & edges
    let prevCellIdx = -1;
    let prevCellTime = nowTime;

    for (let i = 0; i < samples.length; i++) {
      const curr = samples[i];
      const next = samples[i + 1];

      if (!next) {
        addBusyFootprint(curr.x, curr.y, curr.t - safetyBufferSec * 0.5, curr.t + safetyBufferSec);
        continue;
      }

      const segDist = Math.hypot(next.x - curr.x, next.y - curr.y);
      const subSteps = Math.max(1, Math.ceil(segDist / (cellSize * 0.45)));
      const dtSeg = Math.max(0.05, next.t - curr.t);

      for (let s = 0; s <= subSteps; s++) {
        const frac = s / subSteps;
        const px = curr.x + (next.x - curr.x) * frac;
        const py = curr.y + (next.y - curr.y) * frac;
        const pt = curr.t + dtSeg * frac;
        const c = Math.floor(px / cellSize);
        const r = Math.floor(py / cellSize);
        if (c < 1 || c >= gridCols - 1 || r < 1 || r >= gridRows - 1) continue;

        const cellIdx = r * gridCols + c;
        addBusyFootprint(px, py, pt - safetyBufferSec * 0.6, pt + safetyBufferSec * 0.95);

        if (prevCellIdx !== -1 && prevCellIdx !== cellIdx) {
          addEdge(prevCellIdx, cellIdx, Math.min(prevCellTime, pt) - 0.45, Math.max(prevCellTime, pt) + 0.55);
        }
        prevCellIdx = cellIdx;
        prevCellTime = pt;
      }
    }
  }

  return { busyMap, edgeConstraints, reservationsCount };
}

function findSpatialAStarFallback(opts: SippSolveOptions): SippWaypoint[] {
  const {
    grid,
    gridCols,
    gridRows,
    cellSize,
    startCol,
    startRow,
    targetCol,
    targetRow,
    nowTime,
    robotSpeed,
    avoidDynamicIndices,
  } = opts;

  const speed = Math.max(30, robotSpeed || 65);
  const totalCells = gridCols * gridRows;
  const closed = new Uint8Array(totalCells);
  const gScore = new Float32Array(totalCells).fill(1e9);
  const parent = new Int32Array(totalCells).fill(-1);
  const startIdx = startRow * gridCols + startCol;
  const targetIdx = targetRow * gridCols + targetCol;

  const heap = new MinHeap();
  gScore[startIdx] = 0;
  heap.push({
    stateKey: String(startIdx),
    cellIdx: startIdx,
    c: startCol,
    r: startRow,
    intervalIdx: 0,
    g: 0,
    f: Math.hypot(targetCol - startCol, targetRow - startRow),
  });

  const isBlocked = (c: number, r: number) =>
    c < 1 || c >= gridCols - 1 || r < 1 || r >= gridRows - 1 || grid[r * gridCols + c] > 0;

  let iter = 0;
  while (heap.size > 0 && iter++ < 2500) {
    const curr = heap.pop()!;
    if (closed[curr.cellIdx]) continue;
    if (curr.cellIdx === targetIdx) {
      const raw: Array<{ c: number; r: number }> = [];
      let cur = targetIdx;
      while (cur !== -1) {
        raw.push({ c: cur % gridCols, r: Math.floor(cur / gridCols) });
        cur = parent[cur];
      }
      raw.reverse();
      let tAcc = nowTime;
      return raw.map((pt, idx) => {
        if (idx > 0) {
          const prev = raw[idx - 1];
          tAcc += (Math.hypot(pt.c - prev.c, pt.r - prev.r) * cellSize) / speed;
        }
        return {
          c: pt.c,
          r: pt.r,
          x: pt.c * cellSize + cellSize / 2,
          y: pt.r * cellSize + cellSize / 2,
          t: tAcc,
          waitDuration: 0,
        };
      });
    }
    closed[curr.cellIdx] = 1;

    for (const n of NEIGHBORS) {
      const nc = curr.c + n.dc;
      const nr = curr.r + n.dr;
      if (nc < 1 || nc >= gridCols - 1 || nr < 1 || nr >= gridRows - 1) continue;
      const nIdx = nr * gridCols + nc;
      if (closed[nIdx]) continue;
      if (grid[nIdx] > 0 && nIdx !== targetIdx) continue;
      if (avoidDynamicIndices && avoidDynamicIndices.has(nIdx) && nIdx !== targetIdx) continue;
      if (n.dc !== 0 && n.dr !== 0) {
        if (grid[curr.r * gridCols + (curr.c + n.dc)] > 0 || grid[(curr.r + n.dr) * gridCols + curr.c] > 0) {
          continue;
        }
      }
      const penalty =
        isBlocked(nc + 1, nr) || isBlocked(nc - 1, nr) || isBlocked(nc, nr + 1) || isBlocked(nc, nr - 1)
          ? 0.5
          : 0;
      const tentativeG = gScore[curr.cellIdx] + n.cost + penalty;
      if (tentativeG < gScore[nIdx]) {
        parent[nIdx] = curr.cellIdx;
        gScore[nIdx] = tentativeG;
        heap.push({
          stateKey: String(nIdx),
          cellIdx: nIdx,
          c: nc,
          r: nr,
          intervalIdx: 0,
          g: tentativeG,
          f: tentativeG + Math.hypot(targetCol - nc, targetRow - nr),
        });
      }
    }
  }
  return [];
}

export function findSippPath(opts: SippSolveOptions): SippSolveResult {
  const t0 = performance.now();
  const {
    grid,
    gridCols,
    gridRows,
    cellSize,
    startCol,
    startRow,
    targetCol,
    targetRow,
    nowTime,
    robotSpeed,
    avoidDynamicIndices,
    maxIterations = 3600,
  } = opts;

  if (startCol === targetCol && startRow === targetRow) {
    return {
      path: [
        {
          c: targetCol,
          r: targetRow,
          x: targetCol * cellSize + cellSize / 2,
          y: targetRow * cellSize + cellSize / 2,
          t: nowTime,
          waitDuration: 0,
        },
      ],
      algorithm: 'SIPP',
      solveMs: 0,
      intervalsEvaluated: 1,
      waitActions: 0,
      reservationsCount: 0,
    };
  }

  const speed = Math.max(30, robotSpeed || 65);
  const startIdx = startRow * gridCols + startCol;
  const targetIdx = targetRow * gridCols + targetCol;

  const { busyMap, edgeConstraints, reservationsCount } = buildDynamicReservations(opts);
  const safeIntervalCache = new Map<number, SafeInterval[]>();

  const getSafeIntervals = (cellIdx: number): SafeInterval[] => {
    let cached = safeIntervalCache.get(cellIdx);
    if (!cached) {
      const busy = busyMap.get(cellIdx) || [];
      // Always allow robot to exist at its current start cell at nowTime
      if (cellIdx === startIdx) {
        const filtered = busy.filter((b) => b.start > nowTime + 0.35);
        cached = buildSafeIntervalsFromBusy(filtered, nowTime);
      } else {
        cached = buildSafeIntervalsFromBusy(busy, nowTime);
      }
      safeIntervalCache.set(cellIdx, cached);
    }
    return cached;
  };

  const hasEdgeSwapConflict = (fromCell: number, toCell: number, moveStart: number, moveEnd: number): boolean => {
    // Check if a higher-priority peer moves in the exact reverse direction (toCell -> fromCell)
    const reverseKey = `${toCell}->${fromCell}`;
    const list = edgeConstraints.get(reverseKey);
    if (!list) return false;
    for (const c of list) {
      if (moveStart <= c.tEnd && moveEnd >= c.tStart) {
        return true;
      }
    }
    return false;
  };

  const isStaticBlocked = (c: number, r: number) =>
    c < 1 || c >= gridCols - 1 || r < 1 || r >= gridRows - 1 || grid[r * gridCols + c] > 0;

  const startIntervals = getSafeIntervals(startIdx);
  let startIntervalIdx = 0;
  for (let i = 0; i < startIntervals.length; i++) {
    if (startIntervals[i].start <= nowTime + 0.05 && startIntervals[i].end >= nowTime) {
      startIntervalIdx = i;
      break;
    }
  }

  const startStateKey = `${startIdx}:${startIntervalIdx}`;
  const gScore = new Map<string, number>();
  const closed = new Set<string>();
  const parentMap = new Map<
    string,
    { prevKey: string | null; c: number; r: number; arrivalTime: number; waitDuration: number }
  >();

  const heuristicTime = (c: number, r: number) => (Math.hypot(targetCol - c, targetRow - r) * cellSize) / speed;

  gScore.set(startStateKey, nowTime);
  parentMap.set(startStateKey, {
    prevKey: null,
    c: startCol,
    r: startRow,
    arrivalTime: nowTime,
    waitDuration: 0,
  });

  const openHeap = new MinHeap();
  openHeap.push({
    stateKey: startStateKey,
    cellIdx: startIdx,
    c: startCol,
    r: startRow,
    intervalIdx: startIntervalIdx,
    g: nowTime,
    f: nowTime + heuristicTime(startCol, startRow),
  });

  let iterations = 0;
  let intervalsEvaluated = 0;

  while (openHeap.size > 0 && iterations++ < maxIterations) {
    const current = openHeap.pop()!;
    if (closed.has(current.stateKey)) continue;
    closed.add(current.stateKey);

    if (current.cellIdx === targetIdx) {
      const path: SippWaypoint[] = [];
      let cursorKey: string | null = current.stateKey;
      let waitActions = 0;

      while (cursorKey) {
        const rec = parentMap.get(cursorKey);
        if (!rec) break;
        if (rec.waitDuration > 0.08) waitActions++;
        path.push({
          c: rec.c,
          r: rec.r,
          x: rec.c * cellSize + cellSize / 2,
          y: rec.r * cellSize + cellSize / 2,
          t: rec.arrivalTime,
          waitDuration: rec.waitDuration,
        });
        cursorKey = rec.prevKey;
      }
      path.reverse();

      const solveMs = performance.now() - t0;
      recordStats('SIPP', solveMs, intervalsEvaluated, waitActions, reservationsCount);

      return {
        path,
        algorithm: 'SIPP',
        solveMs,
        intervalsEvaluated,
        waitActions,
        reservationsCount,
      };
    }

    const currIntervals = getSafeIntervals(current.cellIdx);
    const currSafe = currIntervals[current.intervalIdx];
    if (!currSafe) continue;

    for (const n of NEIGHBORS) {
      const nc = current.c + n.dc;
      const nr = current.r + n.dr;
      if (nc < 1 || nc >= gridCols - 1 || nr < 1 || nr >= gridRows - 1) continue;
      const nIdx = nr * gridCols + nc;

      if (grid[nIdx] > 0 && nIdx !== targetIdx) continue;
      if (avoidDynamicIndices && avoidDynamicIndices.has(nIdx) && nIdx !== targetIdx) continue;

      // Prevent diagonal corner cutting through static racks/obstacles
      if (n.dc !== 0 && n.dr !== 0) {
        if (
          grid[current.r * gridCols + (current.c + n.dc)] > 0 ||
          grid[(current.r + n.dr) * gridCols + current.c] > 0
        ) {
          continue;
        }
      }

      // Rack-wall clearance bias + right-hand lane discipline so AMRs stay clear of racks
      // and opposing traffic naturally keeps to opposite sides of 3-cell aisles
      let wallNear =
        isStaticBlocked(nc + 1, nr) ||
        isStaticBlocked(nc - 1, nr) ||
        isStaticBlocked(nc, nr + 1) ||
        isStaticBlocked(nc, nr - 1);
      const rightSideBlocked =
        (n.dc > 0 && isStaticBlocked(nc, nr + 1)) ||
        (n.dc < 0 && isStaticBlocked(nc, nr - 1)) ||
        (n.dr > 0 && isStaticBlocked(nc - 1, nr)) ||
        (n.dr < 0 && isStaticBlocked(nc + 1, nr));
      const leftSideBlocked =
        (n.dc > 0 && isStaticBlocked(nc, nr - 1)) ||
        (n.dc < 0 && isStaticBlocked(nc, nr + 1)) ||
        (n.dr > 0 && isStaticBlocked(nc + 1, nr)) ||
        (n.dr < 0 && isStaticBlocked(nc - 1, nr));

      let clearancePenaltySec = 0;
      if (leftSideBlocked) {
        // Discourage hugging the oncoming (left) rack wall
        clearancePenaltySec = (0.75 * cellSize) / speed;
      } else if (wallNear && !rightSideBlocked) {
        clearancePenaltySec = (0.55 * cellSize) / speed;
      } else if (rightSideBlocked) {
        // Gentle rack buffer even on right-hand side so center-aisle is preferred when solo
        clearancePenaltySec = (0.22 * cellSize) / speed;
      }

      const moveTime = (n.cost * cellSize) / speed;
      const earliestArrive = current.g + moveTime;
      const latestArrive = currSafe.end + moveTime;

      const nextIntervals = getSafeIntervals(nIdx);
      for (let i = 0; i < nextIntervals.length; i++) {
        intervalsEvaluated++;
        const nextSafe = nextIntervals[i];
        if (nextSafe.end < earliestArrive) continue;
        if (nextSafe.start > latestArrive) break;

        let arrivalTime = Math.max(earliestArrive, nextSafe.start);
        let departTime = arrivalTime - moveTime;

        // If head-on edge swap conflicts, try delaying departure slightly within both intervals
        if (hasEdgeSwapConflict(current.cellIdx, nIdx, departTime, arrivalTime)) {
          const delayedArrival = arrivalTime + 0.55;
          const delayedDepart = delayedArrival - moveTime;
          if (
            delayedDepart <= currSafe.end &&
            delayedArrival <= nextSafe.end &&
            !hasEdgeSwapConflict(current.cellIdx, nIdx, delayedDepart, delayedArrival)
          ) {
            arrivalTime = delayedArrival;
            departTime = delayedDepart;
          } else {
            continue;
          }
        }

        const waitDuration = Math.max(0, departTime - current.g);
        const stateKey = `${nIdx}:${i}`;
        if (closed.has(stateKey)) continue;

        const effectiveG = arrivalTime + clearancePenaltySec;
        const prevBest = gScore.get(stateKey);
        if (prevBest === undefined || effectiveG < prevBest - 1e-4) {
          gScore.set(stateKey, effectiveG);
          parentMap.set(stateKey, {
            prevKey: current.stateKey,
            c: nc,
            r: nr,
            arrivalTime,
            waitDuration,
          });
          openHeap.push({
            stateKey,
            cellIdx: nIdx,
            c: nc,
            r: nr,
            intervalIdx: i,
            g: arrivalTime,
            f: effectiveG + heuristicTime(nc, nr),
          });
        }
      }
    }
  }

  // Automatic fallback to spatial A* if strict SIPP fails (prevents deadlocks in narrow aisles)
  const fallbackPath = findSpatialAStarFallback(opts);
  const solveMs = performance.now() - t0;
  recordStats('A*_FALLBACK', solveMs, intervalsEvaluated, 0, reservationsCount);

  return {
    path: fallbackPath,
    algorithm: 'A*_FALLBACK',
    solveMs,
    intervalsEvaluated,
    waitActions: 0,
    reservationsCount,
  };
}

function recordStats(
  algorithm: 'SIPP' | 'A*_FALLBACK',
  solveMs: number,
  intervalsEvaluated: number,
  waitActions: number,
  reservationsCount: number
): void {
  stats.totalSolves++;
  if (algorithm === 'SIPP') stats.sippSolves++;
  else stats.fallbackSolves++;
  stats.totalWaitActions += waitActions;
  stats.lastSolveMs = solveMs;
  stats.avgSolveMs =
    stats.totalSolves === 1 ? solveMs : stats.avgSolveMs * 0.85 + solveMs * 0.15;
  stats.lastIntervalsEvaluated = intervalsEvaluated;
  stats.lastReservationsCount = reservationsCount;
  stats.lastAlgorithm = algorithm;
}

export function getSippStats(): SippStats {
  return { ...stats };
}

export function resetSippStats(): void {
  stats.totalSolves = 0;
  stats.sippSolves = 0;
  stats.fallbackSolves = 0;
  stats.totalWaitActions = 0;
  stats.lastSolveMs = 0;
  stats.avgSolveMs = 0;
  stats.lastIntervalsEvaluated = 0;
  stats.lastReservationsCount = 0;
  stats.lastAlgorithm = 'SIPP';
}

const sippBridge = {
  findSippPath,
  getStats: getSippStats,
  resetStats: resetSippStats,
};

if (typeof window !== 'undefined') {
  (window as any).__SIPP_PLANNER__ = sippBridge;
}

export default sippBridge;
