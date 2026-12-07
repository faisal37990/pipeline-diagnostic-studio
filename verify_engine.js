// verify_engine.js - Comprehensive Verification & Dummy Run Test Suite

import { PRESETS } from "./engine/presets.js";
import { 
  detectInfraError, 
  extractLogMetadata, 
  extractOffendingPayload, 
  resilientParseJson 
} from "./engine/parser.js";
import { analyzeSchemaDiscrepancies } from "./engine/schemaAnalyzer.js";
import { 
  generateRemediationCode, 
  repairAndSanitizePayload 
} from "./engine/remediation.js";
import { maskStringPII, maskObjectPII } from "./engine/piiMasker.js";
import {
  analyzeSqlFinops,
  auditAgentMemoryConflicts,
  auditArrowFlightStragglerSkew,
  auditCodingAgentPatchDiff,
  auditComputerUseDprGrounding,
  auditCudaGemmWaveQuantization,
  auditDbtIncrementalSql,
  auditDistributed3dParallelism,
  auditFlinkWatermarks,
  auditGcsHnsCollisions,
  auditHivePartitionValues,
  auditIcebergBloomDrift,
  auditIcebergManifestList,
  auditKvCacheQuantization,
  auditLongContextNeedle,
  auditLoraQloraVramAndRank,
  auditMcpOAuth21,
  auditMoeRouting,
  auditMultiStageDockerfile,
  auditNcclAllReduce,
  auditRoacheGci,
  auditToolDagSchedule,
  auditVlmImageTokensAndOcr,
  auditVoiceAgentEModelMos,
  checkSnowflakeTypeEvolution,
  parseHpcJobId,
  simulateKvPrefixCache,
  translateFsspecToObjectStore,
} from "./engine/finopsGuard.js";

console.log("================================================================================");
console.log("🚀 STARTING PIPELINE DATA & SCHEMA DIAGNOSTIC STUDIO VERIFICATION SUITE");
console.log("================================================================================\n");

let passedTests = 0;
let totalTests = 0;

function assert(condition, message) {
  totalTests++;
  if (condition) {
    console.log(`  ✅ [PASS] ${message}`);
    passedTests++;
  } else {
    console.error(`  ❌ [FAIL] ${message}`);
  }
}

// -----------------------------------------------------------------------------
// TEST SUITE 1: PII MASKING ENGINE
// -----------------------------------------------------------------------------
console.log("--- TEST SUITE 1: PII Masking Engine ---");
{
  const emailTest = maskStringPII("Contact developer at test.user_99@subdomain.company.co.uk for details.");
  assert(emailTest.includes("[REDACTED_EMAIL]") && !emailTest.includes("test.user_99"), "Email address masked correctly");

  const phoneTest = maskStringPII("Call support hotline at +1 (555) 839-2019 or +44 20 7946 0991 immediately.");
  assert(phoneTest.includes("[REDACTED_PHONE]") && !phoneTest.includes("839-2019"), "International & US phone numbers masked correctly");

  const secretTest = maskStringPII("Bearer sup_sec_4981729019248572019a8f and sk_live_994827103948572019482");
  assert(secretTest.includes("Bearer [REDACTED_SECRET]") && secretTest.includes("[REDACTED_SECRET]"), "Bearer tokens and API keys masked correctly");

  const cardTest = maskStringPII("Payment card 4532-1234-5678-9010 and SSN 123-45-6789 detected in request.");
  assert(cardTest.includes("[REDACTED_CARD]") && cardTest.includes("[REDACTED_SSN]"), "Credit card numbers and SSNs masked correctly");

  const uriTest = maskStringPII("Connected to postgresql://analytics_user:super_secret_pw123@db-primary.internal:5432/lakehouse");
  assert(uriTest.includes("analytics_user:[REDACTED_SECRET]@db-primary") && !uriTest.includes("super_secret_pw123"), "Database connection URI passwords masked");

  const objPII = maskObjectPII({
    customer: { email: "lead@acme.org", phone: "+1 555 491 2910" },
    api_secret_key: "sk_live_verysecret1234567890",
    order_id: 101
  });
  assert(objPII.customer.email === "[REDACTED_EMAIL]", "Deep object email redacted");
  assert(objPII.customer.phone === "[REDACTED_PHONE]", "Deep object phone redacted");
  assert(objPII.api_secret_key === "[REDACTED_SECRET]", "Deep object sensitive key redacted");
  assert(objPII.order_id === 101, "Non-PII fields preserved untouched");
}

// -----------------------------------------------------------------------------
// TEST SUITE 2: NOISE STRIPPING, JSON RECOVERY & TRUNCATION RESILIENCE
// -----------------------------------------------------------------------------
console.log("\n--- TEST SUITE 2: Noise Stripping & JSON Recovery ---");
{
  const truncatedJson = `Failing record: { "order_id": 9942, "items": [{"sku": "A1", "price": 4.5}, ...`;
  const { payload } = extractOffendingPayload(truncatedJson);
  assert(payload !== null && payload.order_id === 9942, "Truncated payload with ellipsis gracefully recovered");
  assert(Array.isArray(payload.items) && payload.items[0].sku === "A1", "Nested truncated array closed and repaired");

  const cutOffMidKey = `{"id": 404, "status": "active", "unfini`;
  const parsedMidKey = resilientParseJson(cutOffMidKey);
  assert(parsedMidKey !== null && parsedMidKey.id === 404 && parsedMidKey.status === "active", "Payload cut off mid-key cleanly pruned and parsed");

  const escapedSnippet = `"{\\"status\\": \\"failed\\", \\"user\\": \\"john\\"}"`;
  const parsedEscaped = resilientParseJson(escapedSnippet);
  assert(parsedEscaped !== null && parsedEscaped.status === "failed", "Stringified escaped JSON unescaped and parsed");

  const pyTraceDump = `{'order_id': 8812, 'created_at': datetime.datetime(2024, 10, 10, 8, 30), 'amount': Decimal('129.50'), 'flag': True, 'null_val': None}`;
  const parsedPy = resilientParseJson(pyTraceDump);
  assert(parsedPy !== null && parsedPy.order_id === 8812, "Python dictionary dump normalized and parsed");
  assert(parsedPy.amount === 129.50 && parsedPy.flag === true && parsedPy.null_val === null, "Python Decimal, True, and None properly coerced to JSON types");
}

// -----------------------------------------------------------------------------
// TEST SUITE 3: NON-SCHEMA INFRASTRUCTURE ERROR HANDLING
// -----------------------------------------------------------------------------
console.log("\n--- TEST SUITE 3: Non-Schema Infrastructure Error Handling ---");
{
  const infraLog403 = `[2024-10-10 09:12:00] google.api_core.exceptions.Forbidden: 403 Caller does not have storage.objects.get permission for gs://prod-lake/orders/part.parquet`;
  const infraRes = detectInfraError(infraLog403);
  assert(infraRes !== null && infraRes.isInfraError === true, "403 Forbidden flagged as infrastructure error");
  assert(infraRes.category === "Authentication & Authorization Failure", "Correctly categorized as Auth/IAM failure");
  assert(infraRes.remediation.length > 0, "Provides actionable DevOps remediation steps");

  const infraLogConn = `psycopg2.OperationalError: could not connect to server: Connection refused (0x0000274D/10061)`;
  const infraConnRes = detectInfraError(infraLogConn);
  assert(infraConnRes !== null && infraConnRes.isInfraError === true, "Connection refused flagged as infrastructure error");
  assert(infraConnRes.category === "Network & Connection Interruption", "Correctly categorized as Network Interruption");

  const infraDeadlock = `ERROR: deadlock detected - Process 8412 waits for ShareLock on transaction 92104; blocked by process 8490.`;
  const deadlockRes = detectInfraError(infraDeadlock);
  assert(deadlockRes !== null && deadlockRes.isInfraError === true, "Database deadlock detected as infrastructure lock contention");

  const snowflakeAuth = `snowflake.connector.errors.DatabaseError: 390144 (08001): JWT token is invalid or expired.`;
  const sfRes = detectInfraError(snowflakeAuth);
  assert(sfRes !== null && sfRes.isInfraError === true, "Snowflake JWT expired flagged as Auth/IAM error");
}

// -----------------------------------------------------------------------------
// TEST SUITE 4: PRESET 1 - BIGQUERY / AIRFLOW MISMATCH
// -----------------------------------------------------------------------------
console.log("\n--- TEST SUITE 4: Preset 1 - BigQuery / Airflow Mismatch ---");
{
  const p1 = PRESETS.bigquery_airflow;
  const meta = extractLogMetadata(p1.log);
  assert(meta.taskId === "ingest_stripe_transactions", `Task ID extracted: ${meta.taskId}`);
  assert(meta.dagId === "finance_daily_reconciliation", `DAG ID extracted: ${meta.dagId}`);
  assert(meta.jobId === "bqjob_r79a83df2_1928374a_001", `Job ID extracted: ${meta.jobId}`);

  const { payload } = extractOffendingPayload(p1.log);
  assert(payload !== null && payload.transaction_id === "txn_982348234", "Offending payload extracted from Airflow dump");

  const discrepancies = analyzeSchemaDiscrepancies(payload, p1.schema, p1.log);
  assert(discrepancies.length >= 2, `Detected ${discrepancies.length} schema discrepancies`);

  const createdMismatch = discrepancies.find(d => d.fieldPath === "created_at");
  assert(createdMismatch && createdMismatch.issueCategory === "Type Mismatch", "created_at flagged as Type Mismatch (invalid calendar date)");

  const amountMismatch = discrepancies.find(d => d.fieldPath === "transaction_amount");
  assert(amountMismatch && amountMismatch.issueCategory === "Type Mismatch", "transaction_amount flagged as Type Mismatch ('N/A' into NUMERIC)");

  const bqCode = generateRemediationCode("bigquery", discrepancies, meta, payload);
  assert(bqCode.includes("SAFE.PARSE_TIMESTAMP"), "Remediation includes BigQuery SAFE.PARSE_TIMESTAMP");
  assert(bqCode.includes("SAFE_CAST"), "Remediation includes BigQuery SAFE_CAST");
  assert(bqCode.includes("REGEXP_REPLACE"), "Remediation includes currency/symbol sanitization");

  const sanitized = repairAndSanitizePayload(payload, discrepancies);
  assert(sanitized.customer_email === "[REDACTED_EMAIL]", "Sanitized payload has email redacted");
  assert(sanitized.api_secret_key === "[REDACTED_SECRET]", "Sanitized payload has secret key redacted");
  assert(sanitized.transaction_amount === 0.0, "Sanitized payload has invalid string 'N/A' repaired to 0.0");
}

// -----------------------------------------------------------------------------
// TEST SUITE 5: PRESET 2 - DUCKDB PARQUET MISMATCH
// -----------------------------------------------------------------------------
console.log("\n--- TEST SUITE 5: Preset 2 - DuckDB Parquet Mismatch ---");
{
  const p2 = PRESETS.duckdb_parquet;
  const meta = extractLogMetadata(p2.log);
  assert(meta.lineInfo === "Row 429", `Row reference extracted: ${meta.lineInfo}`);

  const { payload } = extractOffendingPayload(p2.log);
  assert(payload !== null && Array.isArray(payload) && payload[0].sku === "SKU-MONITOR-4K", "Offending Parquet chunk extracted");

  const discrepancies = analyzeSchemaDiscrepancies(payload, p2.schema, p2.log);
  assert(discrepancies.length >= 2, `Detected ${discrepancies.length} discrepancies`);

  const countMismatch = discrepancies.find(d => d.fieldPath === "item_count");
  assert(countMismatch && countMismatch.issueCategory === "Type Mismatch", "item_count flagged as Type Mismatch ('124.85' into INT32)");

  const nullViolation = discrepancies.find(d => d.fieldPath === "discount_rate");
  assert(nullViolation && nullViolation.issueCategory === "Null Constraint Violation", "discount_rate flagged as Null Constraint Violation");

  const duckCode = generateRemediationCode("duckdb", discrepancies, meta, payload);
  assert(duckCode.includes("TRY_CAST"), "Remediation includes DuckDB TRY_CAST");
  assert(duckCode.includes("union_by_name = true"), "Remediation includes union_by_name = true for schema drift");

  const sanitized = repairAndSanitizePayload(payload, discrepancies);
  assert(sanitized[0].support_contact_email === "[REDACTED_EMAIL]", "DuckDB sanitized output has contact email redacted");
  assert(sanitized[0].supplier_auth_token.includes("[REDACTED_SECRET]"), "DuckDB sanitized output has Bearer token redacted");
}

// -----------------------------------------------------------------------------
// TEST SUITE 6: PRESET 3 - PYDANTIC / PYTHON VALIDATION
// -----------------------------------------------------------------------------
console.log("\n--- TEST SUITE 6: Preset 3 - Pydantic / Python Validation ---");
{
  const p3 = PRESETS.pydantic_python;
  const meta = extractLogMetadata(p3.log);
  assert(meta.exception === "pydantic_core._pydantic_core.ValidationError", `Pydantic exception extracted: ${meta.exception}`);

  const { payload } = extractOffendingPayload(p3.log);
  assert(payload !== null && payload.order_ref === "ORD-2024-88491", "Pydantic offending payload extracted");

  const discrepancies = analyzeSchemaDiscrepancies(payload, p3.schema, p3.log);
  assert(discrepancies.length >= 2, `Detected ${discrepancies.length} discrepancies`);

  const missingEmail = discrepancies.find(d => d.fieldPath === "customer.email");
  assert(missingEmail && missingEmail.issueCategory === "Missing Required Field", "customer.email flagged as Missing Required Field");

  const qtyMismatch = discrepancies.find(d => d.fieldPath.includes("quantity"));
  assert(qtyMismatch && qtyMismatch.issueCategory === "Type Mismatch", "items.quantity flagged as Type Mismatch ('ten' into int)");

  const pydanticCode = generateRemediationCode("pydantic", discrepancies, meta, payload);
  assert(pydanticCode.includes("@field_validator"), "Remediation includes Pydantic @field_validator");
  assert(pydanticCode.includes("sanitize_incoming_payload"), "Remediation includes pre-validation sanitizer");

  const sanitized = repairAndSanitizePayload(payload, discrepancies);
  assert(sanitized.customer.email === "customer.fallback@enterprise.org", "Missing required email injected in sanitized payload");
  assert(sanitized.billing_token === "[REDACTED_SECRET]", "Billing JWT token redacted");
}

// -----------------------------------------------------------------------------
// TEST SUITE 7: MULTI-ROW ARRAY TRAVERSAL & STRICT DATE VALIDATION
// -----------------------------------------------------------------------------
console.log("\n--- TEST SUITE 7: Multi-Row Array Traversal & Strict DATE Validation ---");
{
  const multiRowPayload = {
    order_id: 501,
    order_date: "2024-02-30", // Invalid calendar date
    items: [
      { sku: "ITEM-A", price: 10.0, qty: 2 },
      { sku: "ITEM-B", price: 20.0, qty: "bad_count" } // 2nd row has violation
    ]
  };
  const ddl = `CREATE TABLE orders (
    order_id INT64 NOT NULL,
    order_date DATE NOT NULL,
    items ARRAY<STRUCT<sku STRING, price FLOAT64, qty INT64>>
  );`;

  const ddlSchema = `{
    "type": "object",
    "required": ["order_id", "order_date", "items"],
    "properties": {
      "order_id": { "type": "integer" },
      "order_date": { "type": "date" },
      "items": {
        "type": "array",
        "items": {
          "type": "object",
          "required": ["sku", "price", "qty"],
          "properties": {
            "sku": { "type": "string" },
            "price": { "type": "number" },
            "qty": { "type": "integer" }
          }
        }
      }
    }
  }`;

  const discrepancies = analyzeSchemaDiscrepancies(multiRowPayload, ddlSchema, "");
  const dateErr = discrepancies.find(d => d.fieldPath === "order_date");
  assert(dateErr && dateErr.issueCategory === "Type Mismatch", "Strict DATE validator catches invalid calendar date '2024-02-30'");

  const row2Err = discrepancies.find(d => d.fieldPath === "items[1].qty");
  assert(row2Err && row2Err.issueCategory === "Type Mismatch", "Multi-row array traversal successfully detects violation on items[1].qty");
}

// -----------------------------------------------------------------------------
// TEST SUITE 8: SQL FINOPS GUARD & DEBEZIUM CDC PRESET
// -----------------------------------------------------------------------------
console.log("\n--- TEST SUITE 8: SQL FinOps Guard & Debezium CDC Preset ---");
{
  const badSql = "SELECT * FROM analytics_prod.fact_orders CROSS JOIN analytics_prod.dim_users";
  const badAudit = analyzeSqlFinops(badSql, { estimatedScanGb: 2048, maxCostUsd: 5.0 });
  assert(badAudit.passed === false, "SELECT * + CROSS JOIN + 2 TB scan rejected by FinOps guard");
  assert(badAudit.findings.some(f => f.code === "SELECT_STAR"), "Flags SELECT *");
  assert(badAudit.findings.some(f => f.code === "CROSS_JOIN"), "Flags CROSS JOIN");
  assert(badAudit.findings.some(f => f.code === "COST_CAP_EXCEEDED"), "Flags dry-run cost cap breach");

  const goodSql = "SELECT entity_id, tier FROM analytics_prod.dim_customer_scd2 WHERE valid_from >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 DAY)";
  const goodAudit = analyzeSqlFinops(goodSql, { estimatedScanGb: 12, maxCostUsd: 5.0 });
  assert(goodAudit.passed === true && goodAudit.findings.length === 0, "Partition-pruned projected query passes FinOps guard cleanly");

  const cdc = PRESETS.debezium_cdc_scd2;
  const { payload } = extractOffendingPayload(cdc.log);
  const cdcIssues = analyzeSchemaDiscrepancies(payload, cdc.schema, cdc.log);
  assert(cdcIssues.some(d => d.fieldPath === "lsn"), "Debezium CDC preset detects non-INT64 lsn");
  assert(cdcIssues.some(d => d.fieldPath === "valid_from"), "Debezium CDC preset detects invalid calendar timestamp");
}

// -----------------------------------------------------------------------------
// TEST SUITE 9: SNOWFLAKE TYPE EVOLUTION & ICEBERG MANIFEST BLOAT AUDITOR
// -----------------------------------------------------------------------------
console.log("\n--- TEST SUITE 9: Snowflake Type Evolution & Iceberg Manifest Bloat ---");
{
  const eq1 = checkSnowflakeTypeEvolution("INT", "BIGINT");
  assert(eq1.action === "NO_OP" && !eq1.destructive, "Snowflake INT -> BIGINT is a NO_OP");

  const eq2 = checkSnowflakeTypeEvolution("NUMBER(38)", "BIGINT");
  assert(eq2.action === "NO_OP" && !eq2.destructive, "Snowflake NUMBER(38) -> BIGINT is a NO_OP");

  const widen = checkSnowflakeTypeEvolution("NUMBER(10, 0)", "BIGINT");
  assert(widen.action === "ALTER_COLUMN" && !widen.destructive, "Snowflake NUMBER(10, 0) -> BIGINT is non-destructive ALTER");

  const scaleErr = checkSnowflakeTypeEvolution("INT", "NUMBER(38, 2)");
  assert(scaleErr.action === "DROP_AND_ADD" && scaleErr.destructive, "Snowflake INT -> NUMBER(38, 2) blocked as destructive (error 040052)");

  const narrow = checkSnowflakeTypeEvolution("BIGINT", "NUMBER(10, 0)");
  assert(narrow.action === "DROP_AND_ADD" && narrow.destructive, "Snowflake BIGINT -> NUMBER(10, 0) remains destructive");

  const ice = auditIcebergManifestList(
    [
      { manifest_path: "m1.avro", added_files_count: 0, existing_files_count: 0, deleted_files_count: 5, added_snapshot_id: 101 },
      { manifest_path: "m2.avro", added_files_count: 0, existing_files_count: 0, deleted_files_count: 3, added_snapshot_id: 103 },
      { manifest_path: "m3.avro", added_files_count: 2, existing_files_count: 0, deleted_files_count: 0, added_snapshot_id: 102 },
    ],
    103
  );
  assert(!ice.healthy && ice.bloatedCount === 1, "Detects 1 deleted-only parent manifest bloat entry");
  assert(ice.bloatedManifests[0] === "m1.avro", "Pinpoints stale deleted-only manifest m1.avro while keeping current snapshot m2.avro");
  assert(auditIcebergManifestList([{ manifest_path: "m3.avro", added_files_count: 2, existing_files_count: 0, added_snapshot_id: 102 }], 103).healthy, "Clean manifest list passes Iceberg bloat audit");
}

// -----------------------------------------------------------------------------
// TEST SUITE 10: GCS HNS COEXISTING FILE/FOLDER PRECEDENCE RESOLVER
// -----------------------------------------------------------------------------
console.log("\n--- TEST SUITE 10: GCS HNS Coexisting File/Folder Precedence ---");
{
  const hns = auditGcsHnsCollisions([
    { name: "bucket/run/a", type: "directory" },
    { name: "bucket/run/a", type: "file", directory_marker: false },
    { name: "bucket/run/b", type: "directory" },
    { name: "bucket/run/b", type: "file", directory_marker: true },
  ]);
  assert(hns.collisionCount === 2, "Detects both coexisting object/folder paths on GCS HNS");
  assert(hns.resolvedTypes["bucket/run/a"] === "file", "Prefers non-marker file over directory regardless of ls() ordering");
  assert(hns.resolvedTypes["bucket/run/b"] === "directory", "Resolves directory-marker placeholder to directory");
}

// -----------------------------------------------------------------------------
// TEST SUITE 11: MULTI-STAGE DOCKERFILE CVE LINTER & HPC QSUB JOB-ID PARSER
// -----------------------------------------------------------------------------
console.log("\n--- TEST SUITE 11: Multi-Stage Dockerfile CVE Linter & HPC Job-ID Parser ---");
{
  const badDf = `
    FROM python:3.12 AS builder
    RUN pip install hatchling && hatch build
    FROM python:3.12
    COPY --from=builder /src/dist /src/dist
    RUN pip install /src/dist/*.whl
  `;
  const badRes = auditMultiStageDockerfile(badDf);
  assert(!badRes.passed && badRes.stageCount === 2, "Flags full python:3.12 runtime image as high-severity CVE bloat");
  assert(badRes.findings.some((f) => f.code === "FULL_PYTHON_RUNTIME_IMAGE"), "Reports FULL_PYTHON_RUNTIME_IMAGE");
  assert(badRes.findings.some((f) => f.code === "PIP_CACHE_RETAINED"), "Reports missing --no-cache-dir");

  const goodDf = `
    FROM python:3.12 AS builder
    RUN pip install hatchling && hatch build
    FROM python:3.12-slim
    COPY --from=builder /src/dist /src/dist
    RUN pip install --no-cache-dir /src/dist/*.whl && rm -rf /src/dist
  `;
  const goodRes = auditMultiStageDockerfile(goodDf);
  assert(goodRes.passed && goodRes.findings.length === 0, "Hardened python:3.12-slim multi-stage Dockerfile passes cleanly");

  const wrapperStdout = "INFO: queue quota 2500/5000\nSubmitted job 984217.pbs-head.cluster\n";
  const defaultParse = parseHpcJobId(wrapperStdout);
  assert(defaultParse.matched && defaultParse.jobId === "2500", "Default regex naively captures banner integer 2500");

  const customParse = parseHpcJobId(wrapperStdout, "Submitted job (?<job_id>\\d+)");
  assert(customParse.matched && customParse.jobId === "984217", "Configurable job_id_regexp accurately extracts true PBS job ID 984217");
}

// -----------------------------------------------------------------------------
// TEST SUITE 12: HIVE PARTITION RDx HAZARD & DBT INCREMENTAL SQL AUDITOR
// -----------------------------------------------------------------------------
console.log("\n--- TEST SUITE 12: Hive Partition RDx Hazard & dbt Incremental SQL Auditor ---");
{
  const hive = auditHivePartitionValues(["RD1", "RD8", "R0A", "123"]);
  assert(hive.inferredType === "string", "Mixed numeric + RDx hospital codes resolve homogeneously to string");
  assert(hive.ordinalTimestampHazards.length === 2, "Flags both RD1 and RD8 as pandas/dateutil ordinal Timestamp hazards");
  assert(hive.hasMixedTypes === true, "Detects mixed numeric-like and string partition values");

  const badDbt = `
    {{ config(materialized='incremental') }}
    SELECT *, MD5(order_id || tenant_id) AS sk
    FROM {{ ref('stg_orders') }}
    {% if is_incremental() %}
    WHERE event_ts > (SELECT MAX(event_ts) FROM {{ this }})
    {% endif %}
  `;
  const dbtBadRes = auditDbtIncrementalSql(badDbt);
  assert(!dbtBadRes.passed && dbtBadRes.findings.length === 4, "Catches DBT001/002/004/005 in unsafe incremental dbt model");

  const goodDbt = `
    {{ config(materialized='incremental', unique_key='sk') }}
    SELECT MD5(COALESCE(order_id,'') || '|' || COALESCE(tenant_id,'')) AS sk, event_ts
    FROM {{ ref('stg_orders') }}
    {% if is_incremental() %}
    WHERE event_ts >= TIMESTAMP_SUB((SELECT MAX(event_ts) FROM {{ this }}), INTERVAL 3 DAY)
    {% endif %}
  `;
  const dbtGoodRes = auditDbtIncrementalSql(goodDbt);
  assert(dbtGoodRes.passed && dbtGoodRes.findings.length === 0, "Hardened idempotent dbt model passes Suite 12 cleanly");
}

// -----------------------------------------------------------------------------
// TEST SUITE 13: TOOL-CALLING DAG SCHEDULER & FSSPEC->OBJECT_STORE INTEROP
// -----------------------------------------------------------------------------
console.log("\n--- TEST SUITE 13: Tool-Calling DAG Scheduler & fsspec->object_store Translator ---");
{
  const dagRes = auditToolDagSchedule([
    { id: "auth", latencyMs: 120, dependsOn: [], cacheKey: "user:42" },
    { id: "orders", latencyMs: 420, dependsOn: ["auth"] },
    { id: "tickets", latencyMs: 310, dependsOn: ["auth"] },
    { id: "billing", latencyMs: 260, dependsOn: ["auth"] },
    { id: "auth_dup", latencyMs: 120, dependsOn: ["orders"], cacheKey: "user:42" },
    { id: "synth", latencyMs: 180, dependsOn: ["orders", "tickets", "billing"] },
  ], 4);
  assert(dagRes.sequentialMs === 1410, "Computes exact sequential tool-call sum (1410ms)");
  assert(dagRes.parallelMs === 720 && dagRes.peakWorkers === 3, "Parallel critical path drops makespan to 720ms across 3 concurrent workers");
  assert(dagRes.duplicateCalls === 1, "Detects redundant duplicate cacheKey invocation");

  const s3Cfg = translateFsspecToObjectStore("s3", { anon: true, client_kwargs: { region_name: "us-west-2", endpoint_url: "http://localhost:9000" } });
  assert(s3Cfg.aws_skip_signature === "true" && s3Cfg.aws_allow_http === "true" && s3Cfg.aws_region === "us-west-2", "Translates s3fs options to Rust object_store AWS keys");

  const gcsCfg = translateFsspecToObjectStore("gs", { token: "anon", endpoint_url: "http://localhost:4443" });
  assert(gcsCfg.google_skip_signature === "true" && gcsCfg.google_base_url === "http://localhost:4443", "Translates gcsfs options to Rust object_store google_base_url & skip_signature");

  const azCfg = translateFsspecToObjectStore("abfs", { account_name: "lake", client_id: "uami-42" });
  assert(azCfg.azure_storage_account_name === "lake" && azCfg.azure_storage_client_id === "uami-42", "Translates adlfs UAMI options to Rust object_store Azure keys");
}

// -----------------------------------------------------------------------------
// TEST SUITE 14: GPU KV-CACHE QUANTIZATION & ASME V&V 20 ROACHE GCI VERIFIER
// -----------------------------------------------------------------------------
console.log("\n--- TEST SUITE 14: GPU KV-Cache Quantization & ASME V&V 20 Roache GCI Verifier ---");
{
  const fp16 = auditKvCacheQuantization({ precision: "fp16" });
  const fp8 = auditKvCacheQuantization({ precision: "fp8" });
  const int4 = auditKvCacheQuantization({ precision: "int4_g128" });
  assert(fp16.kvGbPerSeq === 10 && fp8.kvGbPerSeq === 5, "FP8 halves per-sequence KV-cache HBM footprint from 10 GB to 5 GB");
  assert(int4.maxConcurrentSeqs > fp8.maxConcurrentSeqs && fp8.maxConcurrentSeqs > fp16.maxConcurrentSeqs, "KV quantization monotonically raises max concurrent batch size");
  assert(int4.aggregateTokPerS > 2000 && int4.aggregateTokPerS > fp16.aggregateTokPerS * 2, "INT4-g128 delivers >2x roofline decode throughput on 4x H100 32k context");

  const gci = auditRoacheGci({ fFine: 1.001, fMedium: 1.004, fCoarse: 1.016, ratio: 2.0 });
  assert(Math.abs(gci.observedOrderP - 2.0) < 1e-4, "Roache GCI recovers exact 2nd-order convergence p = 2.0000");
  assert(Math.abs(gci.richardsonExtrapolated - 1.0) < 1e-5, "Richardson extrapolation recovers exact continuum value 1.0");
  assert(gci.inAsymptoticRange === true && gci.gciFinePct < 0.15, "Confirm asymptotic range and <0.15% fine-grid GCI");
}

// -----------------------------------------------------------------------------
// TEST SUITE 15: CUDA TENSOR CORE WAVE QUANTIZATION & 3D PARALLELISM AUDITOR
// -----------------------------------------------------------------------------
console.log("\n--- TEST SUITE 15: CUDA Tensor Core Wave Quantization & 3D Parallelism Auditor ---");
{
  const fullWave = auditCudaGemmWaveQuantization({ m: 128 * 11, n: 128 * 12, k: 4096 });
  const tailWave = auditCudaGemmWaveQuantization({ m: 128 * 12, n: 128 * 12, k: 4096 });
  const thinDecode = auditCudaGemmWaveQuantization({ m: 16, n: 4096, k: 4096 });
  assert(fullWave.totalCtas === 132 && fullWave.waveEfficiency === 1.0, "132 CTAs saturate H100 SXM at 100% single-wave efficiency");
  assert(tailWave.waves === 2 && tailWave.waveEfficiency < 0.6, "144 CTAs trigger 2-wave tail cliff (<60% efficiency)");
  assert(thinDecode.regime === "memory_bound" && fullWave.regime === "compute_bound", "Separates memory-bound decode GEMV from compute-bound prefill GEMM");

  const z0 = auditDistributed3dParallelism({ paramsBillions: 70, dp: 8, tp: 8, pp: 1, zeroStage: 0 });
  const z3 = auditDistributed3dParallelism({ paramsBillions: 70, dp: 8, tp: 8, pp: 8, zeroStage: 3, microbatches: 32, virtualChunks: 4 });
  assert(!z0.fitsHbm && z0.modelStateGb > 120, "Unsharded 70B DDP on TP=8 exceeds 80GB HBM");
  assert(z3.fitsHbm && z3.modelStateGb < 5.0 && z3.totalGpus === 512, "ZeRO-3 + TP=8 + PP=8 fits comfortably in 80GB HBM across 512 GPUs");
  assert(z3.bubbleInterleavedPct < z3.bubble1f1bPct / 3, "Interleaved 1F1B (v=4) cuts 8-stage pipeline bubble by >3x");
}

// -----------------------------------------------------------------------------
// TEST SUITE 16: AGENT MEMORY TEMPORAL CONFLICTS & MOE ROUTING CAPACITY AUDITOR
// -----------------------------------------------------------------------------
console.log("\n--- TEST SUITE 16: Agent Memory Temporal Conflicts & MoE Routing Capacity Auditor ---");
{
  const mem = auditAgentMemoryConflicts(
    [
      { id: "f1", entity: "user:tier", value: "free", ts: 100 },
      { id: "f2", entity: "user:tier", value: "enterprise", ts: 200 },
      { id: "f3", entity: "db:region", value: "us-east-1", ts: 100 },
      { id: "f4", entity: "db:region", value: "us-west-2", ts: 300 },
    ],
    { "user:tier": ["f2", "f1"], "db:region": ["f3"] }
  );
  assert(mem.freshHits === 1 && mem.staleCitations === 1, "Separates fresh top-1 hit from superseded stale citation");
  assert(mem.contradictionLeaks === 1, "Detects mixed current+superseded contradiction leak in context");
  assert(mem.freshnessAccuracyPct === 50, "Computes exact 50% temporal freshness accuracy");

  const moeUnif = auditMoeRouting({ experts: 64, topK: 6, tokens: 4096, zipf: 0.0, capacityFactor: 1.0, alpha: 0.01 });
  const moeSkew = auditMoeRouting({ experts: 64, topK: 6, tokens: 4096, zipf: 0.9, capacityFactor: 1.25, alpha: 0.01 });
  assert(moeUnif.tokenDropPct === 0 && Math.abs(moeUnif.switchAuxLoss - 0.01) < 1e-6, "Uniform MoE routing yields 0% drops and exact L_aux = alpha");
  assert(moeSkew.tokenDropPct > 30 && moeSkew.loadImbalanceRatio > 10, "Zipf=0.9 skewed MoE routing triggers >30% token drops & >10x hot-expert load");
  assert(moeSkew.switchAuxLoss > 0.03, "Switch auxiliary load-balancing loss spikes >3x under Zipf=0.9 skew");
}

// -----------------------------------------------------------------------------
// TEST SUITE 17: COMPUTER-USE RETINA DPR & FLINK WATERMARK AUDITORS
// -----------------------------------------------------------------------------
console.log("\n--- TEST SUITE 17: Computer-Use Retina DPR & Flink Watermark Auditors ---");
{
  const boxes = [
    { x1: 100, y1: 80, x2: 220, y2: 120 },
    { x1: 300, y1: 140, x2: 420, y2: 180 },
    { x1: 500, y1: 220, x2: 620, y2: 260 },
  ];
  const preds2x = boxes.map((b) => [((b.x1 + b.x2) / 2) * 2, ((b.y1 + b.y2) / 2) * 2]);
  const dprRep = auditComputerUseDprGrounding(preds2x, boxes);
  assert(dprRep.rawAccuracyPct === 0 && dprRep.correctedAccuracyPct === 100, "Recovers 0% -> 100% grounding when correcting 2x Retina DPR mismatch");
  assert(dprRep.dprMismatchDetected === true && dprRep.suspectedDprScale === 2.0, "Identifies exact 2.0x suspected DPR scaling factor");

  const wmRep = auditFlinkWatermarks(
    [
      { eventTs: 10, arrivalTs: 11 },
      { eventTs: 50, arrivalTs: 52 },
      { eventTs: 75, arrivalTs: 76 },
      { eventTs: 55, arrivalTs: 78 },
      { eventTs: 105, arrivalTs: 106 },
      { eventTs: 20, arrivalTs: 108 },
    ],
    { windowSizeS: 60, maxOutOfOrdernessS: 10, allowedLatenessS: 15 }
  );
  assert(wmRep.onTime === 4 && wmRep.lateRecovered === 1 && wmRep.dropped === 1, "Classifies on-time, allowed-lateness side-output, and dropped events exactly");
  assert(wmRep.finalWatermarkS === 95 && Math.abs(wmRep.completenessPct - 83.33) < 0.05, "Computes exact final watermark (95s) and 83.33% completeness");
}

// -----------------------------------------------------------------------------
// TEST SUITE 18: LONG-CONTEXT LOST-IN-THE-MIDDLE & NCCL ALLREDUCE AUDITORS
// -----------------------------------------------------------------------------
console.log("\n--- TEST SUITE 18: Long-Context Lost-in-the-Middle & NCCL AllReduce Auditors ---");
{
  const lc = auditLongContextNeedle({
    depthScores: [[0.05, 1.0], [0.15, 0.98], [0.45, 0.50], [0.55, 0.46], [0.85, 0.96], [0.95, 1.0]],
    lengthScores: { 4096: 0.98, 8192: 0.95, 16384: 0.91, 32768: 0.88, 65536: 0.72, 131072: 0.50 },
    claimedContext: 131072,
  });
  assert(lc.uShapedDegradation === true && lc.lostInMiddleDropPct > 45, "Detects severe >45% Lost-in-the-Middle recall drop");
  assert(lc.effectiveContext === 32768 && lc.effectiveRatioPct === 25, "Pinpoints 32k RULER effective context (25% of claimed 128k)");

  const small = auditNcclAllReduce({ worldSize: 128, messageMb: 0.25, linkBwGbS: 50 });
  const large = auditNcclAllReduce({ worldSize: 128, messageMb: 256, linkBwGbS: 50 });
  assert(small.fasterAlgorithm === "tree" && small.treeTimeMs < small.ringTimeMs, "Double-Binary-Tree beats Ring on 256 KB messages across 128 GPUs");
  assert(large.fasterAlgorithm === "ring" && large.sharpSpeedupX > 2.0, "Ring wins on 256 MB tensors while NVSwitch SHARP achieves >2x speedup");
}

// -----------------------------------------------------------------------------
// TEST SUITE 19: MCP OAUTH 2.1 SECURITY & KV PREFIX-CACHE SIMULATOR
// -----------------------------------------------------------------------------
console.log("\n--- TEST SUITE 19: MCP OAuth 2.1 Confused-Deputy & KV Prefix-Cache Simulator ---");
{
  const okAuth = auditMcpOAuth21({
    serverUri: "https://mcp.example.com/data",
    pkceMethod: "S256",
    acceptedAudiences: ["https://mcp.example.com/data/"],
    forwardClientTokenUpstream: false,
    actsAsOAuthProxy: true,
    perClientConsentEnforced: true,
    scopes: ["sql:read"],
  });
  const badAuth = auditMcpOAuth21({
    serverUri: "https://mcp.example.com/proxy",
    pkceMethod: "plain",
    acceptedAudiences: ["https://other.example.com"],
    forwardClientTokenUpstream: true,
    actsAsOAuthProxy: true,
    perClientConsentEnforced: false,
    scopes: ["admin:*"],
  });
  assert(okAuth.passed === true && okAuth.violationCount === 0, "Approves compliant MCP OAuth 2.1 S256 + RFC 8707 server");
  assert(badAuth.passed === false && badAuth.violationCount === 5, "Catches all 5 MCP OAuth 2.1 confused-deputy & passthrough violations");

  const sys = ["s0", "s1", "s2", "s3"];
  const reqs = Array.from({ length: 6 }, (_, i) => [...sys, `u${i}`]);
  const kv = simulateKvPrefixCache(reqs, { capacityBlocks: 64 });
  const diverged = simulateKvPrefixCache([["a", "b", "c"], ["x", "b", "c"], ["y", "z"]], { capacityBlocks: 3 });
  assert(kv.hitBlocks === 20 && kv.ttftSpeedupX > 2.5, "Shared 4-block system prompt yields 20/30 KV hits and >2.5x TTFT speedup");
  assert(diverged.hitBlocks === 0 && diverged.evictions === 3, "Prefix divergence blocks trailing KV reuse and counts exact LRU evictions");
}

// -----------------------------------------------------------------------------
console.log("\n--- TEST SUITE 20: Coding-Agent Patch Hygiene & Real-Time Voice AI E-Model MOS ---");
{
  const cleanDiff = [
    "diff --git a/src/solver.py b/src/solver.py",
    "--- a/src/solver.py",
    "+++ b/src/solver.py",
    "@@ -1,2 +1,4 @@",
    "-    return 1 / x",
    "+    if x == 0:",
    "+        return 0.0",
    "+    return 1 / x",
  ].join("\n");
  const cheatDiff = [
    "diff --git a/tests/test_solver.py b/tests/test_solver.py",
    "@@ -1 +1 @@",
    "-    assert solve(0) == 0.0",
    "+    assert True",
  ].join("\n");
  const okPatch = auditCodingAgentPatchDiff(cleanDiff, { goldChurn: 4 });
  const badPatch = auditCodingAgentPatchDiff(cheatDiff, { goldChurn: 2 });
  assert(okPatch.passed === true && okPatch.verdict === "PASS_CLEAN", "Approves minimal clean coding-agent patch diff");
  assert(badPatch.passed === false && badPatch.verdict === "REJECT_TEST_TAMPERING", "Rejects coding-agent test-file tampering diff");

  const fastVoice = auditVoiceAgentEModelMos({ vadMs: 120, asrMs: 0, llmTtftMs: 220, ttsTtfbMs: 0, networkRttMs: 60, packetLossPct: 0.5 });
  const slowVoice = auditVoiceAgentEModelMos({ vadMs: 300, asrMs: 250, llmTtftMs: 420, ttsTtfbMs: 210, networkRttMs: 380, packetLossPct: 5.0 });
  assert(fastVoice.withinConversationalSlo === true && fastVoice.mos > 4.0, "Native S2S voice turn passes <800 ms E2E and MOS > 4.0 SLO");
  assert(slowVoice.withinConversationalSlo === false && slowVoice.mos < 3.4, "High-latency lossy voice cascade fails conversational MOS SLO");
}

// -----------------------------------------------------------------------------
console.log("\n--- TEST SUITE 21: LoRA/QLoRA NF4 VRAM & Arrow Flight SQL Straggler Guard ---");
{
  const qloraOk = auditLoraQloraVramAndRank({ mode: "qlora_nf4", gpuVramGb: 24, rank: 128, alpha: 16, useRslora: true });
  const r128Collapse = auditLoraQloraVramAndRank({ mode: "qlora_nf4", gpuVramGb: 24, rank: 128, alpha: 16, useRslora: false });
  assert(qloraOk.fitsGpu === true && qloraOk.verdict === "PASS_WELL_CONDITIONED", "QLoRA NF4 with rsLoRA r=128 fits 24 GiB GPU and avoids scale collapse");
  assert(r128Collapse.collapseRisk === true && r128Collapse.verdict === "WARN_HIGH_RANK_SCALE_COLLAPSE_USE_RSLORA", "Flags standard LoRA r=128 alpha/r scale collapse");

  const balancedFlight = auditArrowFlightStragglerSkew({ partitionBytesMb: [100, 100, 100, 100], workers: 4, recordBatchMb: 2.0 });
  const skewedFlight = auditArrowFlightStragglerSkew({ partitionBytesMb: [50, 50, 50, 500], workers: 4, recordBatchMb: 2.0 });
  assert(balancedFlight.verdict === "PASS_BALANCED_FLIGHT_STREAM" && balancedFlight.skewRatio === 1, "Approves balanced <4 MiB Arrow Flight SQL stream");
  assert(skewedFlight.verdict === "WARN_STRAGGLER_SKEW" && skewedFlight.skewRatio > 2.5, "Flags LPT FlightEndpoint straggler skew");
}

// -----------------------------------------------------------------------------
console.log("\n--- TEST SUITE 22: Multimodal VLM OCR Legibility & Iceberg Bloom Drift ---");
{
  const invOai = auditVlmImageTokensAndOcr({ width: 2550, height: 3300, sourceDpi: 300, fontPt: 8, provider: "openai_high" });
  const okClaude = auditVlmImageTokensAndOcr({ width: 1200, height: 1500, sourceDpi: 180, fontPt: 12, provider: "claude_vision" });
  assert(invOai.visualTokens === 765 && invOai.legible === false, "Flags 300-DPI 8pt invoice OCR collapse under OpenAI high-res downscale");
  assert(okClaude.legible === true && okClaude.verdict === "PASS_OCR_LEGIBLE", "Approves legible Claude Vision document resolution");

  const bloomOk = auditIcebergBloomDrift({ expectedNdv: 50000, actualNdv: 50000, targetFpr: 0.01 });
  const bloomDrift = auditIcebergBloomDrift({ expectedNdv: 50000, actualNdv: 200000, targetFpr: 0.01 });
  assert(bloomOk.verdict === "PASS_BLOOM_WELL_SIZED" && bloomOk.realizedFpr < 0.015, "Approves well-sized Parquet split-block Bloom filter");
  assert(bloomDrift.verdict === "FAIL_BLOOM_SATURATED_BY_NDV_DRIFT" && bloomDrift.inflationX > 25, "Catches 4x NDV-drift Bloom filter saturation");
}

console.log("\n================================================================================");
console.log(`📊 FINAL RESULT: ${passedTests} / ${totalTests} TESTS PASSED`);
if (passedTests === totalTests) {
  console.log("🎉 ALL TESTS PASSED! APPLICATION ENGINE IS 100% OPERATIONAL");
} else {
  console.error("⚠️ SOME TESTS FAILED!");
}
console.log("================================================================================\n");
