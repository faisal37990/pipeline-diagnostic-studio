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
