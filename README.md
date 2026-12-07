# PrivacyGuard 4.1 — CyberShield Problem Statement 16

PrivacyGuard is a self-contained student prototype demonstrating the two central workflows in Problem Statement 16:
1. Data Security Posture Management (DSPM): discover, classify and map PII.
2. Data Subject Request (DSR) orchestration: verify an operator-attested request, erase matching synthetic records, verify erasure and issue evidence.

## Run locally (no external database or cloud account required)
1. Install Node.js 22 or newer.
2. Extract this ZIP and open the `PrivacyGuard_3_0` folder in VS Code.
3. Run `npm install`.
4. Run `npm start`.
5. Open `http://localhost:5000`, register and sign in.
6. Run `npm test` to execute the DSR HTTP integration test and risk-scoring tests (after dependencies install).

The app creates its SQLite database automatically under `data/`. No PostgreSQL server, S3 account, Snowflake account, SMTP credentials or environment variables are required for the included classroom demonstration.

## DSPM workflow
1. Open **DSPM Discovery**.
2. The workspace provisions one local SQLite workspace source and synthetic PostgreSQL, Amazon S3, Snowflake and application-log demo sources.
3. Select **Run discovery scan**.
4. Review the central PII inventory, source mapping, risk levels and classifier confidence.
5. Refresh the inventory after a DSR erasure to confirm the erased subject is no longer rediscovered.

The SQLite Workspace connector reads/writes the app's local SQLite-backed synthetic workspace. The PostgreSQL, S3 and Snowflake connectors are simulated fixtures, not live integrations. Application logs are also synthetic fixtures.

## ML classifier
A self-contained Multinomial Naive Bayes classifier is trained at runtime from bundled labelled synthetic examples. Its model information is available in the DSPM interface and `/api/dspm/model-info`. Existing deterministic PII pattern detectors remain in place for exact identifier detection. The classifier is a small classroom demonstration model, not an enterprise-validated model; its confidence scores must not be interpreted as calibrated real-world probabilities.

## DSR workflow
1. Run DSPM discovery first.
2. Open **DSR Orchestrator**.
3. Use one of the synthetic subjects:
   - `asha.rao@example.test`
   - `rohan.mehta@example.test`
   - `mira.shah@example.test`
4. Submit an Erasure request and confirm the operator-attestation checkbox.
5. Execute the demo erasure.
6. The system clears the synthetic subject's name, email, record key, PII payload and classification data from the discovered-record rows, writes a non-identifying tombstone to prevent demo reseeding, and verifies no matching active records remain.
7. View and download the PDF DSR execution evidence certificate.

Access and Correction requests are recorded for review; the automated execution flow in this prototype currently supports Erasure only. DSR verification and execution events are stored in `dsr_audit_events`, whose `request_id` foreign key references `dsr_jobs(request_id)`. The original `audit_logs` table remains linked to `deletion_requests(request_id)` for the legacy deletion-request module. DSR events are available at `GET /api/dsr/jobs/:id/events`.

## Identity verification limitation
The request verification step is an operator attestation for classroom demonstration. It is not email ownership verification, identity proofing or an automated OTP process. Production identity verification requires an independently configured trusted channel and process.

## Connector and legal limitations
- PostgreSQL, S3 and Snowflake are simulated; no external production systems are accessed or modified.
- The SQLite workspace connector is local to this app and is the only live database-backed connector included without additional setup.
- The PDF is a technical execution evidence record for synthetic data, not a legal GDPR/DPDP compliance certificate.
- This prototype does not guarantee GDPR or DPDP Act compliance.
- Do not upload real personal data. Use synthetic test data only.


## Scan history and risk scoring (4.1 correction)
- Completed scans persist their scan ID, original filename, timestamp, record count, unique finding count, category counts, risk score, risk level, status, masked findings and full risk analysis in the account-scoped SQLite database.
- Scan History and Risk Analyzer read these persisted records. The scan detail endpoint is `GET /api/scans/:id`; the aggregate analyzer endpoint is `GET /api/risk-analyzer`.
- One backend scoring engine in `risk-analyzer.js` is used at scan time and during migration of legacy saved scans. The database stores the canonical integer score and classification; pages do not recalculate them.
- Scoring formula: `round(average sensitivity × volume factor × diversity factor × coverage factor)`, capped to 0–100. Volume factor is `0.90 + 0.12 × log2(unique findings + 1)`. Diversity factor is `1 + 0.08 × (unique categories − 1)` when more than one category is present. Coverage factor is `1 + 0.10 × min(1, affected records / total records)` when a record count is known. A scan with no findings scores 0. Duplicate findings at the same category/location/masked-example key are counted once.
- Sensitivity weights: Name 10, City/Location 10, Email 20, Employee ID 20, Phone 25, Address 30, Date of Birth 35, Financial Information 65, Government Identification 85, Authentication Information 100. Unknown detected categories use a conservative default weight of 20.
- Classification: Low 0–29, Medium 30–59, High 60–79, Critical 80–100. These are illustrative project rules, not a universal security standard.
- Five synthetic CSV fixtures are included under `tests/fixtures/`. Run `npm test` after installing dependencies to execute the CSV scanner/risk tests and the existing DSR HTTP integration test.
- DSR audit-event migration checks the existing foreign-key definition and rebuilds a legacy event table if it does not reference the composite `(user_id, request_id)` key in `dsr_jobs`.

## Checks
- `npm run check` validates JavaScript syntax for the server, database, classifier, scanner, risk analyzer, masker and frontend script.
- `npm test` exercises five synthetic CSV risk scenarios, duplicate-finding handling, risk-band separation, and starts a temporary local server/database to test registration, discovery, all three DSR request types, erasure, subject isolation, reseed prevention, audit history, certificate/PDF generation and the legacy deletion-request route.
- Tests use a temporary database and do not alter your existing `data/privacyguard.db`.



## Verified deletion evidence (4.1 maintenance update)

The **Deletion Requests** page is a request-tracking register; a manually selected status is not proof that data was erased. For a deletion/erasure request, use **Start verified deletion** in the request row. This links the request to a user-scoped DSR Orchestrator job and moves the request to Processing. In DSR Orchestrator, choose **Execute & verify deletion**. The executor operates only on PrivacyGuard's synthetic demo inventory, clears matching PII fields, re-queries the inventory, and marks the linked request Completed only when zero active matches remain. The request register then displays **Verified · 0 remaining**.

The DSR job register provides separate **View certificate** and **Download PDF** actions only after verification passes. A failed or incomplete verification does not produce a completion certificate. Legacy requests without a linked DSR job remain **Not executed / not verified**, even if their old status field says Completed.

This workflow is a classroom/demo implementation. It does not delete data from external production systems and its certificate is technical demo evidence, not a legal compliance certificate.
