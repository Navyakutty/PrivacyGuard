> **Windows / Node.js note:** This project uses `better-sqlite3` 13.x, which includes prebuilt binaries for current supported Node.js releases such as Node 24. Use Node.js 24 LTS (x64) or Node.js 22. If you previously attempted installation, close terminals running the app, remove the old `node_modules` folder and `package-lock.json`, then run `npm install` again.

# PrivacyGuard – Integrated Project

This is the integrated single-site version of the five submitted modules. The main website is served by one Express application; all browser pages and API routes use the same origin.

## Included modules

- **Frontend & dashboard:** original PrivacyGuard HTML/CSS dashboard, connected to live API data.
- **Smart PII scanner:** CSV/TXT upload and pattern-based detection for email, phone-like values, Aadhaar-like patterns, PAN-like patterns, and names in recognised CSV headers.
- **Privacy risk analyzer:** transparent score, categories, row/column or line exposure map, and recommendations.
- **Automatic data masking:** partial masking or full redaction of detected CSV cells; downloads a separate protected copy.
- **Deletion request management & audit logs:** SQLite-backed request creation, status updates, and activity history. The separate React screen supplied with that module has been merged into the main dashboard workflow rather than deployed as a second website.

## Requirements

- Node.js 20 or newer
- npm

## Run locally (Windows / VS Code)

1. Extract `PrivacyGuard_Final.zip`.
2. Open the extracted `PrivacyGuard_Final` folder in VS Code.
3. Open Terminal → New Terminal.
4. Run:

   ```bash
   npm install
   npm start
   ```

5. Open **http://localhost:5000** in Chrome or Edge.
6. To stop the server, press `Ctrl + C` in the terminal.

Do not open `public/index.html` directly from File Explorer. Open the localhost address so the frontend can reach the API.

## Test workflow

1. Open **PII Scanner** and upload `sample-data.csv` (or another synthetic CSV/TXT under 5 MB).
2. Start the scan. The results show categories, masked examples, and file locations.
3. Open **Risk Analyzer** to view the score, exposure map, and recommendations for that scan.
4. Open **Data Masking** and select partial masking or full redaction. For CSV scans, download the generated masked copy.
5. Open **Deletion Requests**, submit a demo request, and change its status to test the audit trail.
6. Open **Audit Logs** and **Dashboard** to see the recorded activity and updated metrics.

## API routes

- `GET /api/health`
- `GET /api/dashboard`
- `POST /api/scan` – multipart field `file`
- `POST /api/risk-analysis` – scanner result JSON
- `POST /api/mask/file` – multipart fields `file`, `findings` (JSON string), `mode` (`partial` or `redact`)
- `POST /api/mask/findings`
- `GET /api/requests`
- `POST /api/requests`
- `GET /api/requests/:id`
- `PATCH /api/requests/:id`
- `GET /api/audit-logs`

## Render deployment

Create a **Web Service** from this project repository (or upload the extracted project to a Git repository).

- Runtime: Node
- Build command: `npm install`
- Start command: `npm start`
- Health check path: `/api/health`

The app uses `process.env.PORT` automatically. For SQLite persistence on Render, attach a persistent disk and set:

`DATABASE_PATH=/var/data/privacyguard.db`

Mount the disk at `/var/data`. Without a persistent disk, a SQLite database on the service filesystem may be lost when the service is replaced or redeployed. If your Render plan does not support persistent disks, use a managed external database before relying on persistent request/audit data.

## Important prototype limitations

- Use synthetic/demo files only. This project is a student prototype, not a production security product.
- CSV and TXT uploads only; maximum 5 MB. Downloadable file masking currently supports CSV only.
- Detection is pattern-based and can produce false positives or miss information. Aadhaar-like/PAN-like values are not verified against official records. Name detection only works in recognised CSV header columns.
- Risk scores are project prioritisation indicators, not validated security ratings or legal assessments.
- Deletion requests are tracked in the app; the system does **not** automatically delete information from external systems.
- The prototype has no authentication/role-based access control. Do not expose it publicly with real personal information.
- Google Fonts and Chart.js are loaded from CDNs; internet access is needed for those external assets.
