# Changelog

## v1.4.0 (2026-12-06)
- Added `auditMultiStageDockerfile` (multi-stage Python `-slim` CVE & `--no-cache-dir` / wheel-cleanup linter mirroring `dask/dask-kubernetes#982`) and `parseHpcJobId` (configurable `job_id_regexp` verifier for site `qsub` wrappers mirroring `dask/dask-jobqueue#707`).
- Expanded `verify_engine.js` with Test Suite 11 (`79/79` assertions passing).

## v1.3.0 (2026-12-06)
- Added `auditGcsHnsCollisions` (GCS Hierarchical Namespace file/folder precedence resolver mirroring `fsspec/gcsfs#1244`, Test Suite 10).

## v1.2.0 (2026-12-06)
- Added `checkSnowflakeTypeEvolution` (`SQLMesh/sqlmesh#6326`) and `auditIcebergManifestList` (`apache/iceberg-python#4631`, Test Suite 9).

## v1.1.0 (2026-12-06)
- Added `engine/finopsGuard.js`: BigQuery/Snowflake static SQL FinOps & partition-pruning analyzer (`SELECT *`, `CROSS JOIN`, missing partition predicates, and projected dry-run USD cost caps).
- Added `debezium_cdc_scd2` preset covering Debezium CDC LSN type drift and invalid calendar timestamps in BigQuery SCD Type 2 merges.
- Expanded `verify_engine.js` with Test Suite 8 covering FinOps guardrails and Debezium CDC schema diagnostics.

## v1.0.0 (2026-12-06)
- Initial public release with client-side orchestrator log parsing, PII masking, BigQuery/DuckDB/Pydantic schema drift analyzer, remediation generator, and GitHub Pages live deployment.
