# PrivacyGuard 3.0

PrivacyGuard is a student-project prototype for discovering configured PII patterns in CSV/TXT files, reviewing privacy risk, masking detected values, tracking deletion requests and responding to manually reported incidents.

## Feature set

### Data protection and privacy intelligence
1. PII Scanner – configured email, phone-like, Aadhaar-like, PAN-like and labelled-name patterns.
2. Risk Analyzer – category severity, exposure locations and recommendations.
3. Automatic Data Masking – partial masking or full redaction; source upload is not modified.
4. Deletion Request Management – create, track and update requests; no external deletion is performed.
5. Security Audit Logs – user-scoped activity history.
6. Project-defined Privacy Score – derived from the configured scanner risk score.
7. Interactive PII Risk Heatmap – row/column/line locations from the latest scan.
8. Smart Exposure Alerts – high/critical risk notifications.
9. Downloadable Security Reports – PDF summary for saved scans.
10. Privacy Assistant – predefined rule-based explanations.

### Account and workspace
15. User registration.
16. Login and logout with server-side sessions.
17. Light/dark mode.
18. User profile editing, account deletion with password confirmation, and account creation-date display.
19. Admin dashboard and role management. The first registered account is assigned the admin role; later accounts are regular users by default.
20. Notification Center for scan/exposure notifications.
21. Scan History with filename search.
22. Data Export Center for CSV and PDF exports of scans, alerts, audit logs, deletion requests and incident records.
23. Two-factor authentication using authenticator-app TOTP and one-time recovery codes.
24. Account Security Center with password changes, recent login activity and active-session revocation.
25. Responsive layout for desktop, tablet and mobile widths.

### Dedicated Themes page
Ten colour families each have a coordinated dark and light palette:
- Midnight Violet ↔ Lavender
- Ocean Blue ↔ Sky Blue
- Emerald ↔ Mint
- Crimson ↔ Rose
- Graphite ↔ Silver
- Aurora
- Cyber Neon
- Sunset
- Arctic
- Royal

Choose a family and mode separately. Switching between light and dark retains the selected family. Preferences are saved to the signed-in account.

## Requirements and local setup

- Node.js 22 or 24 (64-bit recommended)
- npm

1. Extract the ZIP.
2. Open the inner `PrivacyGuard_3_0` folder in VS Code (the folder containing `package.json`).
3. Open Terminal → New Terminal.
4. Install dependencies:

   ```bash
   npm install
   ```

5. Registration uses email and password directly; no email or phone verification service is required. Set a private recovery question and answer during registration.

6. Start the app:

   ```bash
   npm start
   ```

7. Open `http://localhost:5000`.
8. Register the first account. It receives the administrator role for the demo workspace.

To stop the server, press `Ctrl + C`.

Run syntax checks with `npm run check`.

## Demo workflow

1. Register an account and log in.
2. Open PII Scanner and upload `sample-data.csv`.
3. Review the scan results, Risk Analyzer, Risk Heatmap and Exposure Alerts.
4. Mask the scanned CSV and download the protected copy.
5. Review Scan History and Security Reports.
6. Try Privacy Assistant.
7. Review Security Audit Logs and Notifications.
8. Use Export Center to download workspace summaries.
9. Open Themes and try all ten families in both modes.
10. Open Incident Response to report an issue, set its severity, filter the register and move it through Open → Investigating → Contained → Resolved. Incident creation and status changes are also recorded in Audit Logs.
11. Open My Profile and Account Security. For 2FA, use a compatible authenticator app, verify the generated secret, and save the recovery codes.
12. If signed in as the first registered account, open Admin Dashboard to review account totals and manage roles.

Use synthetic data only. The included sample CSV contains fictional example values.

## Environment variables

- `PORT`: web server port (defaults to 5000).
- `DATABASE_PATH`: optional SQLite database file path. If omitted, the app uses `data/privacyguard.db` inside the project folder.
- `NODE_ENV`: set to `production` when deployed over HTTPS. Session cookies then include the Secure attribute.

## Render deployment

Create a Render Web Service connected to this repository:
- Runtime: Node
- Build command: `npm install`
- Start command: `npm start`
- Health check path: `/api/health`

No persistent disk is configured. Render's service filesystem is ephemeral, so accounts, sessions and records can be lost when the service is replaced or redeployed. For reliable persistence, configure supported persistent storage or migrate to a managed database before relying on user data. Do not set `DATABASE_PATH=/var/data/...` unless a disk is actually mounted at `/var/data`.

## Security and limitations

- Passwords are hashed with bcryptjs. Session tokens are random, stored as SHA-256 hashes in SQLite, and sent in HttpOnly, SameSite=Lax cookies.
- Password changes revoke other active sessions. Users can review/revoke sessions. Login and registration endpoints have a basic in-memory rate limit. State-changing requests with an Origin header are checked against the request host.
- Authenticator TOTP secrets are stored in the local SQLite database. Recovery codes are stored as hashes and each can be used once. Treat the database as sensitive.
- This remains a student prototype, not a production security product. It has not undergone a formal penetration test or security review. It does not include email or SMS verification, enterprise identity integration, distributed rate limiting, a full CSP policy, or a formal incident-response system. Password reset is available through the account recovery question; this is weaker than verified email recovery.
- Detection is pattern-based and may produce false positives or miss personal information. Aadhaar-like/PAN-like matches are not verified against official records. Name detection only works in recognised CSV header columns.
- The privacy score is a project-defined indicator, not an official DPDP score, certification, legal opinion or validated security rating.
- The Privacy Assistant uses predefined rule-based explanations with basic multilingual guidance in English, Hindi, Kannada and Tamil; it is not a connected generative AI model.
- Deletion Requests are tracked in the app; they do not automatically delete information from external systems.
- CSV and TXT uploads only; maximum 5 MB. Downloadable file masking currently supports CSV only.
- Incident Response lets users manually record incidents and move them through Open, Investigating, Contained and Resolved. It is a tracking register, not an automated incident detection or response system. Incident creation and status changes are written to Audit Logs.
- Profile pictures accept PNG/JPG/WebP images up to 2 MB and are stored in the local uploads folder. On ephemeral hosts, these files can be lost after redeployment unless persistent storage is configured.
- Admin role management is intended for a classroom demo. Administrators can manage roles and aggregate counts, but cannot browse other users' uploaded file contents.
- Google Fonts and Chart.js are loaded from CDNs; internet access is needed for those external assets.

## API overview

Public:
- `GET /api/health`
- `GET /api/auth/me`
- `POST /api/auth/register`
- `POST /api/auth/password/recovery-question`, `POST /api/auth/password/reset`
- New accounts use `POST /api/auth/register` and create a recovery question during registration.
- `POST /api/auth/login`
- `POST /api/auth/logout`

Authenticated:
- `GET/PUT /api/profile`, `POST/DELETE /api/profile/avatar`
- `GET/PUT /api/preferences`
- `GET /api/dashboard`
- `POST /api/scan`
- `GET /api/scans`, `GET /api/scans/:id`
- `POST /api/risk-analysis`
- `POST /api/mask/findings`, `POST /api/mask/file`
- `GET/POST /api/requests`, `GET /api/requests/:id`, `PATCH /api/requests/:id`
- `GET /api/audit-logs`, `GET /api/alerts`, `PATCH /api/alerts/:id/read`
- `GET /api/heatmap`, `GET /api/reports/:id`
- `GET/POST /api/incidents`, `PATCH /api/incidents/:id`
- `POST /api/assistant`
- `GET /api/notifications`, `PATCH /api/notifications/:id/read`
- `GET /api/account/sessions`, `DELETE /api/account/sessions/:id`
- `POST /api/account/password`, `PUT /api/account/recovery-question`, `DELETE /api/account`, `GET /api/account/login-activity`
- `POST /api/mfa/setup`, `POST /api/mfa/enable`, `POST /api/mfa/disable`
- `GET /api/exports/:kind` (CSV by default; add `?format=pdf` for PDF)
- Admin only: `GET /api/admin/overview`, `GET /api/admin/users`, `PATCH /api/admin/users/:id/role`


## Current workspace layout

The workspace keeps one Security Audit Logs page as the full activity record; the separate Activity Timeline page has been removed to avoid duplication. Data Lineage, Explainable Detection, Policy Simulator and Smart Data Classification have also been removed from the interface and API. Incident Response remains as a focused incident register with severity, status filters, progress stages and audit-log recording.
