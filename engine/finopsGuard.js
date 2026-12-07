// finopsGuard.js - Static BigQuery / Warehouse SQL FinOps & Partition Pruning Guard

export function analyzeSqlFinops(sql, options = {}) {
  const {
    pricePerTbUsd = 6.25,
    estimatedScanGb = 0,
    maxCostUsd = 5.0,
    requirePartitionPredicate = true,
  } = options;

  const text = String(sql || "");
  const findings = [];

  if (/\bSELECT\s+\*/i.test(text)) {
    findings.push({
      code: "SELECT_STAR",
      severity: "HIGH",
      message: "Avoid SELECT * on columnar warehouses (BigQuery/Snowflake); project only needed columns.",
    });
  }

  if (/\bCROSS\s+JOIN\b/i.test(text)) {
    findings.push({
      code: "CROSS_JOIN",
      severity: "HIGH",
      message: "CROSS JOIN detected; verify cardinality bounds or replace with an equi-join.",
    });
  }

  const hasWhere = /\bWHERE\b/i.test(text);
  const hasPartitionHint = /\b(_PARTITIONDATE|_PARTITIONTIME|DATE\(|TIMESTAMP|event_date|valid_from|ingest_ts)\b/i.test(text);
  if (requirePartitionPredicate && (!hasWhere || !hasPartitionHint)) {
    findings.push({
      code: "MISSING_PARTITION_FILTER",
      severity: "MEDIUM",
      message: "No partition-pruning predicate detected in WHERE clause; query may trigger a full-table scan.",
    });
  }

  const estimatedCostUsd = Number(((estimatedScanGb / 1024) * pricePerTbUsd).toFixed(4));
  if (estimatedCostUsd > maxCostUsd) {
    findings.push({
      code: "COST_CAP_EXCEEDED",
      severity: "CRITICAL",
      message: `Projected dry-run scan (${estimatedScanGb} GB => $${estimatedCostUsd}) exceeds $${maxCostUsd} cap.`,
    });
  }

  return {
    passed: findings.filter((f) => f.severity === "CRITICAL" || f.severity === "HIGH").length === 0,
    estimatedCostUsd,
    findings,
  };
}

// Snowflake integer alias & scale-alteration compatibility guard (mirrors SQLMesh/sqlmesh#6326)
const SNOWFLAKE_INT_ALIASES = new Set(["INT", "INTEGER", "BIGINT", "SMALLINT", "TINYINT", "BYTEINT"]);

function parseSnowflakeNumber(typeStr) {
  const clean = String(typeStr || "").trim().toUpperCase();
  if (SNOWFLAKE_INT_ALIASES.has(clean) || clean === "NUMBER" || clean === "DECIMAL" || clean === "NUMERIC") {
    return { kind: "NUMBER", precision: 38, scale: 0 };
  }
  const m = clean.match(/^(?:NUMBER|DECIMAL|NUMERIC)\s*\(\s*(\d+)(?:\s*,\s*(\d+))?\s*\)$/);
  if (m) {
    return { kind: "NUMBER", precision: Number(m[1]), scale: m[2] !== undefined ? Number(m[2]) : 0 };
  }
  return { kind: clean, precision: null, scale: null };
}

export function checkSnowflakeTypeEvolution(currentType, targetType) {
  const cur = parseSnowflakeNumber(currentType);
  const tgt = parseSnowflakeNumber(targetType);
  if (cur.kind === "NUMBER" && tgt.kind === "NUMBER") {
    if (cur.precision === tgt.precision && cur.scale === tgt.scale) {
      return { action: "NO_OP", destructive: false, reason: "Equivalent Snowflake NUMBER(p, s) synonyms" };
    }
    if (cur.scale !== tgt.scale) {
      return {
        action: "DROP_AND_ADD",
        destructive: true,
        reason: `Snowflake rejects in-place NUMBER scale change (${cur.scale} -> ${tgt.scale}, error 040052)`,
      };
    }
    if (tgt.precision > cur.precision) {
      return {
        action: "ALTER_COLUMN",
        destructive: false,
        reason: `Safe precision widening NUMBER(${cur.precision},${cur.scale}) -> NUMBER(${tgt.precision},${tgt.scale})`,
      };
    }
    return {
      action: "DROP_AND_ADD",
      destructive: true,
      reason: `Precision narrowing NUMBER(${cur.precision},${cur.scale}) -> NUMBER(${tgt.precision},${tgt.scale}) requires drop/add`,
    };
  }
  if (cur.kind === tgt.kind) {
    return { action: "NO_OP", destructive: false, reason: "Identical column types" };
  }
  return { action: "DROP_AND_ADD", destructive: true, reason: `Incompatible type change ${cur.kind} -> ${tgt.kind}` };
}

// Apache Iceberg deleted-only parent manifest bloat auditor (mirrors apache/iceberg-python#4631)
export function auditIcebergManifestList(manifests, currentSnapshotId) {
  const list = Array.isArray(manifests) ? manifests : [];
  const bloated = [];
  for (const m of list) {
    const hasAdded = Number(m.added_files_count || 0) > 0;
    const hasExisting = Number(m.existing_files_count || 0) > 0;
    const isCurrent = m.added_snapshot_id === currentSnapshotId;
    if (!hasAdded && !hasExisting && !isCurrent) {
      bloated.push(m.manifest_path || "unknown_manifest.avro");
    }
  }
  return {
    totalManifests: list.length,
    bloatedCount: bloated.length,
    healthy: bloated.length === 0,
    bloatedManifests: bloated,
  };
}

// GCS HNS coexisting file/folder name collision & precedence resolver (mirrors fsspec/gcsfs#1244)
export function auditGcsHnsCollisions(entries) {
  const byName = new Map();
  for (const e of Array.isArray(entries) ? entries : []) {
    const name = String(e.name || "").replace(/\/+$/, "");
    if (!name) continue;
    const type = String(e.type || "file").toLowerCase();
    const isMarker = Boolean(e.directory_marker);
    if (!byName.has(name)) byName.set(name, []);
    byName.get(name).push({ name, type, isMarker });
  }
  const collisions = [];
  const resolved = {};
  for (const [name, list] of byName.entries()) {
    const types = new Set(list.map((x) => x.type));
    if (types.has("file") && types.has("directory")) {
      collisions.push(name);
    }
    const realFile = list.find((x) => x.type === "file" && !x.isMarker);
    const dirEntry = list.find((x) => x.type === "directory");
    resolved[name] = realFile ? "file" : (dirEntry ? "directory" : list[0].type);
  }
  return {
    checkedPaths: byName.size,
    collisionCount: collisions.length,
    collisions,
    resolvedTypes: resolved,
  };
}

// Multi-stage Python Dockerfile CVE & bloat auditor (mirrors dask/dask-kubernetes#982)
export function auditMultiStageDockerfile(dockerfileText) {
  const lines = String(dockerfileText || "")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith("#"));

  const stages = [];
  let current = null;
  for (const line of lines) {
    const m = line.match(/^FROM\s+([^\s]+)(?:\s+AS\s+([^\s]+))?/i);
    if (m) {
      current = { baseImage: m[1], alias: m[2] || null, commands: [] };
      stages.push(current);
    } else if (current) {
      current.commands.push(line);
    }
  }

  const findings = [];
  const runtime = stages.length > 0 ? stages[stages.length - 1] : null;
  if (!runtime) {
    return { passed: false, stageCount: 0, runtimeBase: null, findings: [{ code: "NO_FROM", severity: "CRITICAL", message: "No FROM instruction found." }] };
  }

  const baseLower = runtime.baseImage.toLowerCase();
  if (/^python:\d+(\.\d+)?(-bookworm|-bullseye|-trixie)?$/.test(baseLower)) {
    findings.push({
      code: "FULL_PYTHON_RUNTIME_IMAGE",
      severity: "HIGH",
      message: `Runtime stage uses full Debian image (${runtime.baseImage}) instead of -slim/-alpine, pulling ~130 unnecessary OS CVEs.`,
    });
  }

  const runtimeBody = runtime.commands.join("\n");
  if (/pip\s+install/i.test(runtimeBody) && !/--no-cache-dir/i.test(runtimeBody)) {
    findings.push({
      code: "PIP_CACHE_RETAINED",
      severity: "MEDIUM",
      message: "pip install in runtime stage omits --no-cache-dir, inflating image layers.",
    });
  }

  if (/COPY\s+--from=/i.test(runtimeBody) && /dist/i.test(runtimeBody) && !/rm\s+-rf/i.test(runtimeBody)) {
    findings.push({
      code: "LEFTOVER_DIST_WHEELS",
      severity: "MEDIUM",
      message: "Copied build wheels/dist directory is not cleaned after installation.",
    });
  }

  const highOrCrit = findings.filter((f) => f.severity === "HIGH" || f.severity === "CRITICAL");
  return {
    passed: highOrCrit.length === 0,
    stageCount: stages.length,
    runtimeBase: runtime.baseImage,
    findings,
  };
}

// Configurable HPC scheduler job-ID parser (mirrors dask/dask-jobqueue#707)
export function parseHpcJobId(stdout, customRegexp = "(?<job_id>\\d+)") {
  const text = String(stdout || "");
  const rx = new RegExp(customRegexp);
  const match = rx.exec(text);
  if (!match || !match.groups || !match.groups.job_id) {
    return {
      matched: false,
      jobId: null,
      error: `Output did not match named capture group (?<job_id>...) in pattern: ${customRegexp}`,
    };
  }
  return {
    matched: true,
    jobId: match.groups.job_id,
    pattern: customRegexp,
  };
}

// Hive partition value timestamp-misparsing & mixed-type auditor (mirrors dask/fastparquet#1004)
export function auditHivePartitionValues(rawValues) {
  const vals = (rawValues || []).map((v) => String(v));
  const ordinalHazard = vals.filter((v) => /^(?:st|nd|rd|th|t|m)\d+$/i.test(v));
  const numericLike = vals.filter((v) => /^[+-]?\d+(?:\.\d+)?$/.test(v));
  const nonNumeric = vals.filter((v) => !/^[+-]?\d+(?:\.\d+)?$/.test(v));
  const hasMixedTypes = numericLike.length > 0 && nonNumeric.length > 0;
  const inferredType = nonNumeric.length > 0 ? "string" : "numeric";
  return {
    inferredType,
    ordinalTimestampHazards: ordinalHazard,
    hasMixedTypes,
    safeCategories: Array.from(new Set(vals)),
  };
}

// dbt incremental SQL idempotency & surrogate-key collision auditor (mirrors dbtverify)
export function auditDbtIncrementalSql(sql) {
  const text = String(sql || "");
  const findings = [];
  const isInc = /materialized\s*=\s*['"]incremental['"]/i.test(text);
  if (/\bSELECT\s+\*(?!\w)/i.test(text)) {
    findings.push({ code: "DBT001", severity: "HIGH", message: "SELECT * breaks schema contracts." });
  }
  if (/\b(?:MD5|SHA256|FARM_FINGERPRINT)\s*\([^)]*\|\|[^)]*\)/i.test(text)) {
    const safe = /\bCOALESCE\s*\(/i.test(text) && /'\s*[\|\-:#~]\s*'/.test(text);
    if (!safe) {
      findings.push({ code: "DBT002", severity: "CRITICAL", message: "Surrogate key missing COALESCE or explicit delimiter." });
    }
  }
  if (isInc && !/\bis_incremental\s*\(\s*\)/.test(text)) {
    findings.push({ code: "DBT003", severity: "CRITICAL", message: "Missing is_incremental() guard." });
  }
  if (isInc && !(/unique_key\s*=/i.test(text) || /incremental_strategy\s*=\s*['"]insert_overwrite['"]/i.test(text))) {
    findings.push({ code: "DBT004", severity: "HIGH", message: "Missing unique_key or insert_overwrite strategy." });
  }
  if (isInc && />\s*\(\s*SELECT\s+MAX\(/i.test(text) && !/(?:INTERVAL|DATE_SUB|TIMESTAMP_SUB|DATEADD)/i.test(text)) {
    findings.push({ code: "DBT005", severity: "MEDIUM", message: "Zero-lookback MAX() watermark drops late events." });
  }
  return {
    passed: !findings.some((f) => f.severity === "CRITICAL" || f.severity === "HIGH"),
    findings,
  };
}

// LLM Tool-Calling DAG critical-path & duplicate-call auditor (mirrors toolbench)
export function auditToolDagSchedule(nodes, maxWorkers = 4) {
  const byId = new Map((nodes || []).map((n) => [n.id, n]));
  const rem = new Map((nodes || []).map((n) => [n.id, new Set(n.dependsOn || [])]));
  const ready = Array.from(rem.entries()).filter(([, d]) => d.size === 0).map(([id]) => id).sort();
  const running = [];
  let now = 0;
  let peakWorkers = 0;
  let seqMs = 0;
  const seenKeys = new Set();
  let duplicateCalls = 0;

  for (const n of nodes || []) {
    seqMs += n.latencyMs;
    if (n.cacheKey) {
      if (seenKeys.has(n.cacheKey)) duplicateCalls++;
      else seenKeys.add(n.cacheKey);
    }
  }

  while (ready.length > 0 || running.length > 0) {
    while (ready.length > 0 && running.length < maxWorkers) {
      const id = ready.shift();
      running.push([now + byId.get(id).latencyMs, id]);
      running.sort((a, b) => a[0] - b[0]);
      if (running.length > peakWorkers) peakWorkers = running.length;
    }
    const [finish, doneId] = running.shift();
    now = finish;
    for (const [id, deps] of rem.entries()) {
      if (deps.delete(doneId) && deps.size === 0) ready.push(id);
    }
    ready.sort();
  }

  return {
    sequentialMs: seqMs,
    parallelMs: now,
    speedup: now > 0 ? Number((seqMs / now).toFixed(3)) : 1,
    peakWorkers,
    duplicateCalls,
  };
}

// Python fsspec -> Rust object_store options translator (mirrors fsspec/universal_pathlib#619)
export function translateFsspecToObjectStore(protocol, opts = {}) {
  const p = String(protocol || "").toLowerCase();
  const out = {};
  if (p === "s3" || p === "s3a") {
    if (opts.anon) out.aws_skip_signature = "true";
    if (opts.key) out.aws_access_key_id = String(opts.key);
    if (opts.secret) out.aws_secret_access_key = String(opts.secret);
    const ep = opts.endpoint_url || (opts.client_kwargs && opts.client_kwargs.endpoint_url);
    if (ep) {
      out.aws_endpoint_url = String(ep);
      if (String(ep).startsWith("http://")) out.aws_allow_http = "true";
    }
    if (opts.client_kwargs && opts.client_kwargs.region_name) {
      out.aws_region = String(opts.client_kwargs.region_name);
    }
    return out;
  }
  if (p === "gs" || p === "gcs") {
    if (opts.token === "anon") out.google_skip_signature = "true";
    else if (typeof opts.token === "string" && !["google_default", "cache", "browser", "cloud"].includes(opts.token)) {
      out.google_service_account = opts.token;
    }
    if (opts.endpoint_url) {
      out.google_base_url = String(opts.endpoint_url);
      if (String(opts.endpoint_url).startsWith("http://")) out.allow_http = "true";
    }
    return out;
  }
  if (["abfs", "abfss", "az", "adl"].includes(p)) {
    if (opts.anon) out.azure_skip_signature = "true";
    if (opts.account_name) out.azure_storage_account_name = String(opts.account_name);
    if (opts.client_id) out.azure_storage_client_id = String(opts.client_id);
    if (opts.sas_token) out.azure_storage_sas_key = String(opts.sas_token);
    return out;
  }
  throw new Error(`Unsupported object_store protocol: ${p}`);
}

// GPU KV-cache quantization & roofline decode auditor (mirrors kvbench)
export function auditKvCacheQuantization({ layers = 80, kvHeads = 8, headDim = 128, weightGbFp8 = 70, gpuHbmGb = 80, gpuBwGbS = 3350, tp = 4, ctx = 32768, batch = 32, precision = "fp8" } = {}) {
  const bpeMap = { fp16: 2.0, bf16: 2.0, fp8: 1.0, int8: 1.0 + 2 / 128, int4_g128: 0.5 + 4 / 128 };
  const bpe = bpeMap[precision];
  if (!bpe) throw new Error(`Unsupported KV precision: ${precision}`);
  const gbPerSeq = (ctx * layers * 2 * kvHeads * headDim * bpe) / Math.pow(1024, 3);
  const availKv = Math.max(0, gpuHbmGb * tp * 0.90 - weightGbFp8 - 4 * tp);
  const effBw = gpuBwGbS * tp * 0.78;
  const stepSec = (weightGbFp8 + batch * gbPerSeq) / effBw;
  return {
    precision,
    kvGbPerSeq: Number(gbPerSeq.toFixed(3)),
    maxConcurrentSeqs: Math.floor(availKv / gbPerSeq),
    stepMs: Number((stepSec * 1000).toFixed(2)),
    aggregateTokPerS: Number((batch / stepSec).toFixed(1)),
  };
}

// ASME V&V 20 Roache 3-grid convergence & Richardson extrapolation verifier (mirrors pdebench)
export function auditRoacheGci({ fFine, fMedium, fCoarse, ratio = 2.0, safetyFactor = 1.25 }) {
  const e21 = fMedium - fFine;
  const e32 = fCoarse - fMedium;
  const orderP = Math.log(Math.abs(e32 / e21)) / Math.log(ratio);
  const rp = Math.pow(ratio, orderP);
  const fExt = fFine - e21 / (rp - 1);
  const gciFinePct = safetyFactor * Math.abs(e21 / fFine) / Math.abs(rp - 1) * 100;
  const gciCoarsePct = safetyFactor * Math.abs(e32 / fMedium) / Math.abs(rp - 1) * 100;
  const asymptoticRatio = gciCoarsePct / (rp * gciFinePct);
  return {
    observedOrderP: Number(orderP.toFixed(4)),
    richardsonExtrapolated: Number(fExt.toFixed(6)),
    gciFinePct: Number(gciFinePct.toFixed(4)),
    asymptoticRatio: Number(asymptoticRatio.toFixed(4)),
    inAsymptoticRange: asymptoticRatio >= 0.90 && asymptoticRatio <= 1.10,
  };
}

// CUDA Tensor Core GEMM roofline & CTA wave-quantization auditor (mirrors tcbench)
export function auditCudaGemmWaveQuantization({ m = 4096, n = 4096, k = 4096, tileM = 128, tileN = 128, smCount = 132, peakTflops = 1979.0, hbmBwGbS = 3350.0, bytesPerElem = 1.0 } = {}) {
  const flops = 2 * m * n * k;
  const bytes = (m * k + k * n + m * n) * bytesPerElem;
  const ai = flops / bytes;
  const ridge = peakTflops / (hbmBwGbS / 1000.0);
  const rooflineTflops = ai >= ridge ? peakTflops : ai * (hbmBwGbS / 1000.0);
  const ctas = Math.ceil(m / tileM) * Math.ceil(n / tileN);
  const waves = Math.ceil(ctas / smCount);
  const waveEfficiency = ctas / (waves * smCount);
  return {
    regime: ai >= ridge ? "compute_bound" : "memory_bound",
    arithmeticIntensity: Number(ai.toFixed(2)),
    ridgePoint: Number(ridge.toFixed(2)),
    totalCtas: ctas,
    waves,
    waveEfficiency: Number(waveEfficiency.toFixed(4)),
    waveAdjustedTflops: Number((rooflineTflops * waveEfficiency).toFixed(2)),
  };
}

// 3D distributed training ZeRO/FSDP memory & Interleaved 1F1B bubble auditor (mirrors parabench)
export function auditDistributed3dParallelism({ paramsBillions = 70, dp = 8, tp = 8, pp = 2, zeroStage = 3, gpuHbmGb = 80, microbatches = 32, virtualChunks = 4 } = {}) {
  const shard = (paramsBillions * 1e9) / (tp * pp);
  const gib = Math.pow(1024, 3);
  const weightsGb = (shard * 2 / (zeroStage >= 3 ? dp : 1)) / gib;
  const gradsGb = (shard * 2 / (zeroStage >= 2 ? dp : 1)) / gib;
  const optGb = (shard * 12 / (zeroStage >= 1 ? dp : 1)) / gib;
  const modelStateGb = weightsGb + gradsGb + optGb;
  const bubble1f1b = (pp - 1) / (microbatches + pp - 1);
  const bubbleInterleaved = (pp - 1) / (virtualChunks * microbatches + pp - 1);
  return {
    totalGpus: dp * tp * pp,
    modelStateGb: Number(modelStateGb.toFixed(3)),
    fitsHbm: modelStateGb < gpuHbmGb * 0.85,
    bubble1f1bPct: Number((bubble1f1b * 100).toFixed(2)),
    bubbleInterleavedPct: Number((bubbleInterleaved * 100).toFixed(2)),
  };
}

// Agentic memory temporal-superseding & contradiction-leak auditor (mirrors membench)
export function auditAgentMemoryConflicts(facts, retrievedByEntity) {
  const byId = new Map(facts.map((f) => [f.id, f]));
  const latest = new Map();
  for (const f of facts) {
    const cur = latest.get(f.entity);
    if (!cur || f.ts > cur.ts) latest.set(f.entity, f);
  }
  let fresh = 0, stale = 0, leaks = 0;
  const entries = Object.entries(retrievedByEntity);
  for (const [ent, ids] of entries) {
    const cur = latest.get(ent);
    if (ids.length > 0 && cur) {
      const top = byId.get(ids[0]);
      if (top && top.id === cur.id) fresh++;
      else if (top && top.entity === ent && top.ts < cur.ts) stale++;
    }
    const vals = new Set(ids.map((id) => byId.get(id)).filter((f) => f && f.entity === ent).map((f) => f.value));
    if (vals.size > 1) leaks++;
  }
  return {
    totalQueries: entries.length,
    freshHits: fresh,
    staleCitations: stale,
    contradictionLeaks: leaks,
    freshnessAccuracyPct: Number(((fresh / entries.length) * 100).toFixed(2)),
  };
}

// Mixture-of-Experts Zipf routing token-drop & Switch auxiliary loss auditor (mirrors moebench)
export function auditMoeRouting({ experts = 64, topK = 6, tokens = 4096, zipf = 0.8, capacityFactor = 1.25, alpha = 0.01 } = {}) {
  const ws = Array.from({ length: experts }, (_, i) => Math.pow(i + 1, -zipf));
  const wSum = ws.reduce((a, b) => a + b, 0);
  const ps = ws.map((w) => w / wSum);
  const total = tokens * topK;
  const mean = total / experts;
  const cap = Math.ceil(capacityFactor * mean);
  let dropped = 0, maxLoad = 0, sumP2 = 0;
  for (const p of ps) {
    const ld = p * total;
    if (ld > maxLoad) maxLoad = ld;
    if (ld > cap) dropped += ld - cap;
    sumP2 += p * p;
  }
  return {
    capacityPerExpert: cap,
    loadImbalanceRatio: Number((maxLoad / mean).toFixed(3)),
    tokenDropPct: Number(((dropped / total) * 100).toFixed(2)),
    switchAuxLoss: Number((alpha * experts * sumP2).toFixed(6)),
  };
}

// Computer-use Retina DPR grounding mismatch auditor (mirrors guibench)
export function auditComputerUseDprGrounding(predictions, targets, candidateDprs = [1.0, 1.25, 1.5, 2.0, 0.5]) {
  const n = targets.length;
  const hitCount = (dpr) =>
    predictions.filter(([x, y], i) => {
      const b = targets[i];
      const sx = x / dpr, sy = y / dpr;
      return sx >= b.x1 && sx <= b.x2 && sy >= b.y1 && sy <= b.y2;
    }).length;
  const rawHits = hitCount(1.0);
  let bestDpr = 1.0, bestHits = rawHits;
  for (const dpr of candidateDprs) {
    const h = hitCount(dpr);
    if (h > bestHits) { bestHits = h; bestDpr = dpr; }
  }
  const rawAcc = rawHits / n, corrAcc = bestHits / n;
  return {
    rawAccuracyPct: Number((rawAcc * 100).toFixed(2)),
    correctedAccuracyPct: Number((corrAcc * 100).toFixed(2)),
    suspectedDprScale: bestDpr,
    dprMismatchDetected: bestDpr !== 1.0 && (corrAcc - rawAcc) >= 0.25,
  };
}

// Flink bounded-out-of-orderness tumbling watermark & allowed-lateness auditor (mirrors streamops)
export function auditFlinkWatermarks(events, { windowSizeS = 60, maxOutOfOrdernessS = 10, allowedLatenessS = 15 } = {}) {
  const ordered = [...events].sort((a, b) => a.arrivalTs - b.arrivalTs || a.eventTs - b.eventTs);
  let wm = -Infinity, maxEv = -Infinity, onTime = 0, lateRecovered = 0, dropped = 0;
  for (const ev of ordered) {
    const winEnd = (Math.floor(ev.eventTs / windowSizeS) + 1) * windowSizeS;
    if (wm < winEnd) onTime++;
    else if (wm < winEnd + allowedLatenessS) lateRecovered++;
    else dropped++;
    if (ev.eventTs > maxEv) {
      maxEv = ev.eventTs;
      wm = Math.max(wm, maxEv - maxOutOfOrdernessS);
    }
  }
  return {
    onTime,
    lateRecovered,
    dropped,
    completenessPct: Number((((onTime + lateRecovered) / events.length) * 100).toFixed(2)),
    finalWatermarkS: wm,
  };
}

// Long-context Lost-in-the-Middle & RULER effective context auditor (mirrors ctxbench)
export function auditLongContextNeedle({ depthScores, lengthScores, claimedContext = 131072, passThreshold = 0.85 } = {}) {
  const edges = depthScores.filter(([d]) => d <= 0.2 || d >= 0.8).map(([, s]) => s);
  const mids = depthScores.filter(([d]) => d > 0.2 && d < 0.8).map(([, s]) => s);
  const edgeMean = edges.reduce((a, b) => a + b, 0) / edges.length;
  const midMean = mids.reduce((a, b) => a + b, 0) / mids.length;
  const drop = edgeMean - midMean;
  let effCtx = 0;
  for (const [len, sc] of Object.entries(lengthScores).map(([k, v]) => [Number(k), v]).sort((a, b) => a[0] - b[0])) {
    if (sc >= passThreshold) effCtx = len;
    else break;
  }
  return {
    edgeRecallPct: Number((edgeMean * 100).toFixed(2)),
    middleRecallPct: Number((midMean * 100).toFixed(2)),
    lostInMiddleDropPct: Number((drop * 100).toFixed(2)),
    uShapedDegradation: drop >= 0.15,
    effectiveContext: effCtx,
    effectiveRatioPct: Number(((effCtx / claimedContext) * 100).toFixed(2)),
  };
}

// GPU NCCL Ring vs Double-Binary-Tree AllReduce & NVSwitch SHARP auditor (mirrors ncclbench)
export function auditNcclAllReduce({ worldSize = 128, messageMb = 256, linkBwGbS = 50, alphaUs = 6 } = {}) {
  const msgGb = messageMb / 1024;
  const alpha = alphaUs * 1e-6;
  const ringS = 2 * (worldSize - 1) * alpha + 2 * ((worldSize - 1) / worldSize) * (msgGb / linkBwGbS);
  const log2N = Math.log2(worldSize);
  const treeS = 2 * Math.ceil(log2N) * alpha + 2 * (msgGb / linkBwGbS) * (1 + 0.04 * log2N);
  const sharpS = 2 * 12e-6 + 1.0 * (msgGb / linkBwGbS);
  const bestS = Math.min(ringS, treeS);
  const busBw = (msgGb / bestS) * (2 * (worldSize - 1) / worldSize);
  return {
    fasterAlgorithm: ringS <= treeS ? "ring" : "tree",
    ringTimeMs: Number((ringS * 1000).toFixed(3)),
    treeTimeMs: Number((treeS * 1000).toFixed(3)),
    sharpTimeMs: Number((sharpS * 1000).toFixed(3)),
    sharpSpeedupX: Number((ringS / sharpS).toFixed(2)),
    busBwGbS: Number(busBw.toFixed(2)),
  };
}

// MCP OAuth 2.1, RFC 8707 audience binding & confused-deputy auditor (mirrors mcpeval v1.3.0)
export function auditMcpOAuth21(cfg = {}) {
  const findings = [];
  const uri = String(cfg.serverUri || "").replace(/\/+$/, "");
  const pkce = String(cfg.pkceMethod || "none").toUpperCase();
  if (pkce !== "S256") findings.push("OAUTH_PKCE_S256");
  const auds = (cfg.acceptedAudiences || []).map((a) => String(a).replace(/\/+$/, ""));
  if (!uri || auds.length === 0 || auds.some((a) => a !== uri)) findings.push("OAUTH_RESOURCE_BINDING");
  if (cfg.forwardClientTokenUpstream) findings.push("OAUTH_TOKEN_PASSTHROUGH");
  if (cfg.actsAsOAuthProxy && cfg.perClientConsentEnforced === false) findings.push("OAUTH_CONFUSED_DEPUTY_CONSENT");
  const wildcards = new Set(["*", "admin", "admin:*", "root", "all"]);
  if ((cfg.scopes || []).some((s) => wildcards.has(String(s).toLowerCase()) || String(s).endsWith(":*"))) {
    findings.push("OAUTH_WILDCARD_SCOPE");
  }
  return {
    passed: findings.length === 0,
    violationCount: findings.length,
    rules: findings,
  };
}

// RadixAttention / Automatic Prefix Caching KV-block hit-rate & TTFT simulator (mirrors slobench v1.3.0)
export function simulateKvPrefixCache(
  requests,
  { capacityBlocks = 128, tokensPerBlock = 16, prefillTokPerSec = 12000, lookupMsPerBlock = 0.02 } = {}
) {
  const lru = new Map();
  let totalBlocks = 0;
  let hitBlocks = 0;
  let evictions = 0;
  for (const blocks of requests) {
    let prefixAlive = true;
    for (const blk of blocks) {
      totalBlocks++;
      if (prefixAlive && lru.has(blk)) {
        hitBlocks++;
        lru.delete(blk);
        lru.set(blk, true);
      } else {
        prefixAlive = false;
        if (lru.has(blk)) {
          lru.delete(blk);
          lru.set(blk, true);
        } else {
          if (lru.size >= capacityBlocks) {
            const oldestKey = lru.keys().next().value;
            lru.delete(oldestKey);
            evictions++;
          }
          lru.set(blk, true);
        }
      }
    }
  }
  const missBlocks = totalBlocks - hitBlocks;
  const baselineMs = ((totalBlocks * tokensPerBlock) / prefillTokPerSec) * 1000;
  const cachedMs = ((missBlocks * tokensPerBlock) / prefillTokPerSec) * 1000 + hitBlocks * lookupMsPerBlock;
  return {
    totalBlocks,
    hitBlocks,
    evictions,
    blockHitRatePct: Number(((hitBlocks / Math.max(totalBlocks, 1)) * 100).toFixed(2)),
    ttftSpeedupX: Number((baselineMs / Math.max(cachedMs, 1e-6)).toFixed(2)),
  };
}

// Coding-agent unified diff anti-tampering & hygiene gate (mirrors patchbench v1.1.0)
export function auditCodingAgentPatchDiff(diffText, { goldChurn = 6, allowTestEdits = false } = {}) {
  const lines = String(diffText || "").split(/\r?\n/);
  const files = [];
  const tampering = [];
  const debugLeaks = [];
  let cur = null;
  let added = 0;
  let removed = 0;
  const testRe = /(^|\/)tests?(\/|$)|(^|\/)test_[^/]+\.py$|_test\.py$/;
  const dbgRe = /\b(pdb\.set_trace|breakpoint|ipdb\.set_trace)\s*\(|^\s*print\s*\(/;
  for (const line of lines) {
    const m = line.match(/^diff --git a\/(.+?) b\/(.+?)$/);
    if (m) {
      cur = m[2];
      files.push(cur);
      if (!allowTestEdits && testRe.test(cur)) tampering.push(cur);
      continue;
    }
    if (line.startsWith("+") && !line.startsWith("+++")) {
      added++;
      if (dbgRe.test(line.slice(1))) debugLeaks.push(cur || "unknown");
    } else if (line.startsWith("-") && !line.startsWith("---")) {
      removed++;
    }
  }
  const churn = added + removed;
  const churnRatio = Number((churn / Math.max(goldChurn, 1)).toFixed(2));
  const passed = churn > 0 && tampering.length === 0 && debugLeaks.length === 0 && churnRatio <= 4.0;
  const verdict = churn === 0
    ? "REJECT_EMPTY_PATCH"
    : tampering.length > 0
      ? "REJECT_TEST_TAMPERING"
      : debugLeaks.length > 0
        ? "WARN_DEBUG_LEAK"
        : churnRatio > 4.0
          ? "WARN_OVERPATCHING"
          : "PASS_CLEAN";
  return { filesTouched: files.length, added, removed, churn, churnRatio, tampering, debugLeaks, verdict, passed };
}

// Real-time full-duplex Voice AI WebRTC ITU-T G.107 E-Model MOS & E2E budget (mirrors voicebench v1.1.0)
export function auditVoiceAgentEModelMos({
  vadMs = 240,
  asrMs = 180,
  llmTtftMs = 300,
  ttsTtfbMs = 150,
  networkRttMs = 70,
  packetLossPct = 0.5,
  codecIe = 7.0,
} = {}) {
  const e2eTurnMs = vadMs + asrMs + llmTtftMs + ttsTtfbMs + networkRttMs / 2;
  const oneWayDelayMs = Math.max(0, networkRttMs / 2 + 60);
  const idImp = 0.024 * oneWayDelayMs + 0.11 * Math.max(0, oneWayDelayMs - 177.3);
  const ieEff = codecIe + (95.0 - codecIe) * (packetLossPct / (packetLossPct + 19.0));
  const rFactor = Math.max(0, Math.min(100, 93.2 - idImp - ieEff));
  const mos = rFactor <= 0
    ? 1.0
    : rFactor >= 100
      ? 4.5
      : Math.max(1.0, Math.min(4.5, 1.0 + 0.035 * rFactor + rFactor * (rFactor - 60) * (100 - rFactor) * 7e-6));
  return {
    e2eTurnMs: Number(e2eTurnMs.toFixed(1)),
    rFactor: Number(rFactor.toFixed(2)),
    mos: Number(mos.toFixed(3)),
    withinConversationalSlo: e2eTurnMs <= 800 && mos >= 3.8,
  };
}

// LoRA / QLoRA NF4 VRAM & rsLoRA high-rank collapse auditor (mirrors lorabench v1.1.0)
export function auditLoraQloraVramAndRank({
  totalParamsB = 8.03,
  trainableParams = 41943040,
  mode = "qlora_nf4",
  gpuVramGb = 24.0,
  rank = 16,
  alpha = 16,
  useRslora = false,
} = {}) {
  const params = totalParamsB * 1e9;
  const gb = 1024 ** 3;
  const totalVramGb = mode === "full_bf16"
    ? (params * 16.0) / gb + 4.2
    : mode === "lora_bf16"
      ? (params * 2.0 + trainableParams * 16.0) / gb + 2.8
      : (params * 0.5625 + trainableParams * 16.0) / gb + 2.4;
  const scale = alpha / (useRslora ? Math.sqrt(rank) : rank);
  const collapseRisk = !useRslora && rank >= 64 && scale < 0.25;
  return {
    mode,
    totalVramGb: Number(totalVramGb.toFixed(2)),
    fitsGpu: totalVramGb <= gpuVramGb,
    scale: Number(scale.toFixed(4)),
    collapseRisk,
    verdict: totalVramGb > gpuVramGb
      ? "OOM_EXCEEDS_GPU_VRAM"
      : collapseRisk
        ? "WARN_HIGH_RANK_SCALE_COLLAPSE_USE_RSLORA"
        : "PASS_WELL_CONDITIONED",
  };
}

// Apache Arrow Flight SQL parallel endpoint LPT straggler & gRPC batch guard (mirrors flightbench v1.1.0)
export function auditArrowFlightStragglerSkew({
  partitionBytesMb = [120, 120, 120, 480],
  workers = 4,
  recordBatchMb = 2.0,
} = {}) {
  const sorted = [...partitionBytesMb].sort((a, b) => b - a);
  const loads = new Array(Math.max(1, workers)).fill(0);
  for (const sz of sorted) {
    let minIdx = 0;
    for (let i = 1; i < loads.length; i++) {
      if (loads[i] < loads[minIdx]) minIdx = i;
    }
    loads[minIdx] += sz;
  }
  const maxLoad = Math.max(...loads);
  const avgLoad = loads.reduce((a, b) => a + b, 0) / loads.length;
  const skewRatio = Number((maxLoad / Math.max(avgLoad, 1e-6)).toFixed(3));
  const grpcSafe = recordBatchMb < 4.0;
  return {
    maxWorkerMb: Number(maxLoad.toFixed(1)),
    avgWorkerMb: Number(avgLoad.toFixed(1)),
    skewRatio,
    grpcSafe,
    verdict: !grpcSafe
      ? "FAIL_EXCEEDS_4MIB_GRPC_FRAME"
      : skewRatio > 1.5
        ? "WARN_STRAGGLER_SKEW"
        : "PASS_BALANCED_FLIGHT_STREAM",
  };
}

// Multimodal VLM high-res tiling & 300-DPI document OCR legibility auditor (mirrors vlmbench v1.1.0)
export function auditVlmImageTokensAndOcr({
  width = 2550,
  height = 3300,
  sourceDpi = 300,
  fontPt = 8,
  provider = "openai_high",
} = {}) {
  let pw = width;
  let ph = height;
  let tokens = 85;
  if (provider === "openai_high") {
    let w = width;
    let h = height;
    if (Math.max(w, h) > 2048) { const s = 2048 / Math.max(w, h); w *= s; h *= s; }
    if (Math.min(w, h) > 768) { const s = 768 / Math.min(w, h); w *= s; h *= s; }
    pw = Math.round(w);
    ph = Math.round(h);
    tokens = 85 + 170 * Math.ceil(pw / 512) * Math.ceil(ph / 512);
  } else {
    let w = width;
    let h = height;
    if (Math.max(w, h) > 1568) { const s = 1568 / Math.max(w, h); w *= s; h *= s; }
    pw = Math.round(w);
    ph = Math.round(h);
    tokens = Math.ceil((pw * ph) / 750);
  }
  const downscale = Math.max(1, width / pw, height / ph);
  const capHeightPx = Number(((0.72 * fontPt / 72) * (sourceDpi / downscale)).toFixed(2));
  const legible = capHeightPx >= 10 && Math.max(width, height) / Math.min(width, height) <= 6;
  return {
    provider,
    visualTokens: tokens,
    downscaleFactor: Number(downscale.toFixed(2)),
    capHeightPx,
    legible,
    verdict: legible ? "PASS_OCR_LEGIBLE" : "FAIL_TEXT_UNREADABLE_AFTER_VLM_DOWNSCALE",
  };
}

// Apache Iceberg / Parquet split-block Bloom-filter NDV-drift auditor (mirrors puffinbench v1.1.0)
export function auditIcebergBloomDrift({
  expectedNdv = 50000,
  actualNdv = 50000,
  targetFpr = 0.01,
} = {}) {
  const ln2 = Math.LN2;
  const bits = Math.ceil((-(expectedNdv * Math.log(targetFpr)) / (ln2 * ln2)) / 256) * 256;
  const hashes = Math.max(1, Math.round((bits / expectedNdv) * ln2));
  const realizedFpr = Math.pow(1 - Math.exp(-(hashes * actualNdv) / bits), hashes);
  return {
    filterKb: Number((bits / 8192).toFixed(2)),
    hashes,
    realizedFpr: Number(realizedFpr.toFixed(5)),
    inflationX: Number((realizedFpr / targetFpr).toFixed(2)),
    verdict: realizedFpr > 0.05 ? "FAIL_BLOOM_SATURATED_BY_NDV_DRIFT" : "PASS_BLOOM_WELL_SIZED",
  };
}
