# Changelog

## v1.1.0 (2026-12-06)
- Added `engine/finopsGuard.js`: BigQuery/Snowflake static SQL FinOps & partition-pruning analyzer (`SELECT *`, `CROSS JOIN`, missing partition predicates, and projected dry-run USD cost caps).
- Added `debezium_cdc_scd2` preset covering Debezium CDC LSN type drift and invalid calendar timestamps in BigQuery SCD Type 2 merges.
- Expanded `verify_engine.js` with Test Suite 8 covering FinOps guardrails and Debezium CDC schema diagnostics.

## v1.0.0 (2026-12-06)
- Initial public release with client-side orchestrator log parsing, PII masking, BigQuery/DuckDB/Pydantic schema drift analyzer, remediation generator, and GitHub Pages live deployment.
