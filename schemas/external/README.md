# Vendored report schemas

These files are used only to validate QuantumGuard's SARIF and CycloneDX output. They are not modified copies of the standards; consult the upstream projects for authoritative schema versions and licenses.

- `sarif-2.1.0.schema.json`: SARIF 2.1.0 official schema, <https://docs.oasis-open.org/sarif/sarif/v2.1.0/cs01/schemas/sarif-schema-2.1.0.json> (OASIS).
- `bom-1.6.schema.json`: CycloneDX 1.6 BOM schema, <https://cyclonedx.org/schema/bom-1.6.schema.json> (CycloneDX/Apache-2.0 project materials).

Validation is performed by `scripts/validate_reports.py`. QuantumGuard's own report schemas are in the parent directory.
