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
