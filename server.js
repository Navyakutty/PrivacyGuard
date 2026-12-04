const express = require('express');
const multer = require('multer');
const path = require('path');
const { randomUUID } = require('crypto');
const db = require('./database');
const { scanFile } = require('./scanner');
const { analyzePrivacyRisk } = require('./risk-analyzer');
const { maskFindings, maskCsvContent } = require('./masker');

const app = express();
const PORT = Number(process.env.PORT) || 5000;
const MAX_FILE_SIZE = 5 * 1024 * 1024;
const PUBLIC_DIR = path.join(__dirname, 'public');

app.disable('x-powered-by');
app.use(express.json({ limit: '5mb' }));
app.use(express.static(PUBLIC_DIR));

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_FILE_SIZE, files: 1 },
  fileFilter: (_req, file, callback) => {
    const extension = path.extname(file.originalname).toLowerCase();
    if (!['.csv', '.txt'].includes(extension)) {
      return callback(new Error('Unsupported file type. Upload a CSV or TXT file.'));
    }
    callback(null, true);
  }
});

function addAuditLog(requestId, action, actor, details) {
  db.prepare(`INSERT INTO audit_logs (request_id, action, actor, details) VALUES (?, ?, ?, ?)`).run(
    requestId || null, action, actor || 'System', typeof details === 'string' ? details : JSON.stringify(details || {})
  );
}

function safeJson(value) {
  try { return JSON.parse(value || '{}'); } catch { return {}; }
}

app.get('/api/health', (_req, res) => {
  res.json({ success: true, service: 'PrivacyGuard', status: 'ready' });
});

app.post('/api/scan', upload.single('file'), (req, res) => {
  if (!req.file) return res.status(400).json({ success: false, error: "No file received. Upload it using the field name 'file'." });
  try {
    const result = scanFile(req.file);
    const risk = analyzePrivacyRisk(result);
    addAuditLog(null, 'FILE_SCANNED', 'User', {
      fileName: req.file.originalname,
      fileType: path.extname(req.file.originalname).slice(1).toUpperCase(),
      totalFindings: result.summary.totalFindings,
      counts: result.summary.counts,
      riskScore: risk.risk.score,
      riskLevel: risk.risk.level,
      riskAnalysis: risk
    });
    res.json({
      success: true,
      fileName: req.file.originalname,
      fileType: path.extname(req.file.originalname).slice(1).toUpperCase(),
      ...result,
      riskAnalysis: risk
    });
  } catch (error) {
    res.status(400).json({ success: false, error: error.message || 'Unable to scan this file.' });
  }
});

app.post('/api/risk-analysis', (req, res) => {
  try {
    const analysis = analyzePrivacyRisk(req.body);
    res.json({ success: true, analysis });
  } catch (error) {
    res.status(400).json({ success: false, error: error.message });
  }
});

app.post('/api/mask/findings', (req, res) => {
  try {
    const findings = req.body?.findings || [];
    const mode = req.body?.mode || 'partial';
    if (!Array.isArray(findings)) return res.status(400).json({ success: false, error: 'findings must be an array.' });
    const maskedFindings = maskFindings(findings, mode);
    addAuditLog(null, 'FINDINGS_MASKED', 'User', { totalMasked: maskedFindings.length, mode });
    res.json({ success: true, mode, totalMasked: maskedFindings.length, maskedFindings });
  } catch (error) {
    res.status(400).json({ success: false, error: error.message });
  }
});

app.post('/api/mask/file', upload.single('file'), (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ success: false, error: "No file uploaded under field 'file'." });
    if (path.extname(req.file.originalname).toLowerCase() !== '.csv') {
      return res.status(415).json({ success: false, error: 'Downloadable file masking currently supports CSV files only. TXT scan results can still be reviewed.' });
    }
    const findings = JSON.parse(req.body.findings || '[]');
    if (!Array.isArray(findings)) return res.status(400).json({ success: false, error: 'findings must be a JSON array.' });
    const mode = req.body.mode || 'partial';
    const maskedContent = maskCsvContent(req.file.buffer.toString('utf8'), findings, mode);
    addAuditLog(null, 'FILE_MASKED', 'User', {
      fileName: req.file.originalname,
      totalMasked: findings.length,
      mode
    });
    res.json({ success: true, fileName: req.file.originalname, mode, totalMasked: findings.length, maskedContent });
  } catch (error) {
    res.status(400).json({ success: false, error: error.message || 'Unable to mask this file.' });
  }
});

// Deletion-request management (request tracking only; it does not erase data in external systems).
app.post('/api/requests', (req, res) => {
  try {
    const { requester_name, requester_email, request_type, description = '' } = req.body || {};
    if (!requester_name?.trim() || !requester_email?.trim() || !request_type?.trim()) {
      return res.status(400).json({ success: false, message: 'Name, email and request type are required.' });
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(requester_email.trim())) {
      return res.status(400).json({ success: false, message: 'Enter a valid email address.' });
    }
    const requestId = `DSR-${randomUUID()}`;
    db.prepare(`INSERT INTO deletion_requests (request_id, requester_name, requester_email, request_type, description) VALUES (?, ?, ?, ?, ?)`)
      .run(requestId, requester_name.trim(), requester_email.trim(), request_type.trim(), String(description).trim());
    addAuditLog(requestId, 'REQUEST_CREATED', 'System', 'New deletion request submitted. This records a request; it does not automatically delete data.');
    res.status(201).json({ success: true, message: 'Request submitted successfully.', request_id: requestId, status: 'Pending' });
  } catch (error) {
    console.error('Create request error:', error);
    res.status(500).json({ success: false, message: 'Unable to create the request.' });
  }
});

app.get('/api/requests', (_req, res) => {
  try {
    const requests = db.prepare('SELECT * FROM deletion_requests ORDER BY created_at DESC, id DESC').all();
    res.json(requests);
  } catch (error) {
    res.status(500).json({ success: false, message: 'Unable to fetch requests.' });
  }
});

app.get('/api/requests/:id', (req, res) => {
  const request = db.prepare('SELECT * FROM deletion_requests WHERE request_id = ?').get(req.params.id);
  if (!request) return res.status(404).json({ success: false, message: 'Request not found.' });
  res.json(request);
});

app.patch('/api/requests/:id', (req, res) => {
  try {
    const { status, actor } = req.body || {};
    const allowed = ['Pending', 'Processing', 'Completed', 'Rejected'];
    if (!allowed.includes(status)) return res.status(400).json({ success: false, message: 'Invalid request status.' });
    const existing = db.prepare('SELECT * FROM deletion_requests WHERE request_id = ?').get(req.params.id);
    if (!existing) return res.status(404).json({ success: false, message: 'Request not found.' });
    if (existing.status === status) return res.status(400).json({ success: false, message: 'Request already has this status.' });
    const transaction = db.transaction(() => {
      db.prepare('UPDATE deletion_requests SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE request_id = ?').run(status, req.params.id);
      addAuditLog(req.params.id, 'STATUS_UPDATED', actor?.trim() || 'Admin', `Status changed from ${existing.status} to ${status}`);
    });
    transaction();
    res.json({ success: true, request_id: req.params.id, status, message: 'Request status updated.' });
  } catch (error) {
    console.error('Update request error:', error);
    res.status(500).json({ success: false, message: 'Unable to update request status.' });
  }
});

app.get('/api/audit-logs', (_req, res) => {
  try {
    const logs = db.prepare('SELECT * FROM audit_logs ORDER BY created_at DESC, id DESC LIMIT 250').all();
    res.json(logs.map(log => ({ ...log, metadata: safeJson(log.details) })));
  } catch (error) {
    res.status(500).json({ success: false, message: 'Unable to fetch audit logs.' });
  }
});

app.get('/api/dashboard', (_req, res) => {
  try {
    const logs = db.prepare('SELECT * FROM audit_logs ORDER BY created_at DESC, id DESC').all();
    const scans = logs.filter(log => log.action === 'FILE_SCANNED').map(log => safeJson(log.details));
    const masks = logs.filter(log => log.action === 'FILE_MASKED');
    const requests = db.prepare('SELECT status, COUNT(*) AS count FROM deletion_requests GROUP BY status').all();
    const requestCounts = Object.fromEntries(requests.map(row => [row.status, row.count]));
    const totalCounts = {};
    scans.forEach(scan => Object.entries(scan.counts || {}).forEach(([key, value]) => { totalCounts[key] = (totalCounts[key] || 0) + Number(value || 0); }));
    const highRiskFiles = scans.filter(scan => ['High', 'Critical'].includes(scan.riskLevel)).length;
    const riskLevels = {
      high: scans.filter(scan => ['High', 'Critical'].includes(scan.riskLevel)).length,
      moderate: scans.filter(scan => scan.riskLevel === 'Moderate').length,
      low: scans.filter(scan => scan.riskLevel === 'Low').length
    };
    const latestScan = scans[0] || null;
    const recent = logs.slice(0, 8).map(log => {
      const meta = safeJson(log.details);
      const label = ({ FILE_SCANNED: 'File scanned', FILE_MASKED: 'Data masked', FINDINGS_MASKED: 'Findings masked', REQUEST_CREATED: 'Request submitted', STATUS_UPDATED: 'Request status updated' })[log.action] || log.action;
      return { type: label, ref: meta.fileName || log.request_id || 'Workspace', date: log.created_at, status: log.action === 'FILE_MASKED' || log.action === 'FINDINGS_MASKED' ? 'Protected' : log.action === 'REQUEST_CREATED' ? 'Pending' : 'Recorded' };
    });
    res.json({
      success: true,
      stats: {
        filesScanned: scans.length,
        piiItems: scans.reduce((sum, scan) => sum + Number(scan.totalFindings || 0), 0),
        highRiskFiles,
        filesMasked: masks.length,
        totalRequests: Object.values(requestCounts).reduce((a, b) => a + b, 0),
        pendingRequests: requestCounts.Pending || 0,
        completedRequests: requestCounts.Completed || 0,
        categoryCounts: totalCounts,
        riskLevels
      },
      latestRisk: latestScan?.riskAnalysis || null,
      recent
    });
  } catch (error) {
    console.error('Dashboard error:', error);
    res.status(500).json({ success: false, message: 'Unable to load dashboard data.' });
  }
});

app.use((req, res, next) => {
  if (req.path.startsWith('/api/')) return next();
  if (req.method !== 'GET') return next();
  res.sendFile(path.join(PUBLIC_DIR, 'index.html'));
});

app.use((error, _req, res, _next) => {
  if (error instanceof multer.MulterError && error.code === 'LIMIT_FILE_SIZE') {
    return res.status(413).json({ success: false, error: 'File is too large. Maximum size is 5 MB.' });
  }
  res.status(400).json({ success: false, error: error.message || 'Request could not be processed.' });
});

app.listen(PORT, () => {
  console.log(`PrivacyGuard is running at http://localhost:${PORT}`);
  console.log(`Database: ${process.env.DATABASE_PATH || path.join(__dirname, 'data', 'privacyguard.db')}`);
});
