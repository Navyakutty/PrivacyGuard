const API = '';
const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

let selectedFile = null;
let lastScanFile = null;
let lastScanResult = null;
let piiChart = null;
let riskChart = null;
let dashboardCache = null;

function showToast(message) {
  const toast = $('#toast');
  toast.textContent = message;
  toast.classList.add('show');
  window.setTimeout(() => toast.classList.remove('show'), 2800);
}

function setMessage(element, message, isError = false) {
  if (!element) return;
  element.textContent = message;
  element.classList.toggle('error', isError);
}

function escapeHTML(value) {
  return String(value ?? '').replace(/[&<>"']/g, char => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  })[char]);
}

function formatDate(value) {
  if (!value) return '—';
  const date = new Date(String(value).replace(' ', 'T') + (String(value).includes('Z') ? '' : 'Z'));
  return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString('en-IN', { dateStyle: 'medium', timeStyle: 'short' });
}

async function apiRequest(url, options = {}) {
  const response = await fetch(`${API}${url}`, options);
  const contentType = response.headers.get('content-type') || '';
  const payload = contentType.includes('application/json') ? await response.json() : null;
  if (!response.ok) throw new Error(payload?.error || payload?.message || `Request failed (${response.status}).`);
  return payload;
}

function go(page) {
  $$('.page').forEach(section => section.classList.toggle('active', section.id === `page-${page}`));
  $$('.nav-link').forEach(button => button.classList.toggle('active', button.dataset.page === page));
  const names = { dashboard: 'Dashboard', scanner: 'PII Scanner', risk: 'Risk Analyzer', masking: 'Data Masking', requests: 'Deletion Requests', audit: 'Audit Logs' };
  $('#pageCrumb').textContent = names[page] || 'Dashboard';
  $('#sidebar').classList.remove('open');
  window.scrollTo({ top: 0, behavior: 'smooth' });
  if (page === 'requests') refreshRequests();
  if (page === 'audit') refreshAudit();
  if (page === 'dashboard') refreshDashboard();
}

$$('.nav-link').forEach(button => button.addEventListener('click', () => go(button.dataset.page)));
$$('[data-go]').forEach(button => button.addEventListener('click', () => go(button.dataset.go)));
$('#mobileMenu').addEventListener('click', () => $('#sidebar').classList.toggle('open'));
$('.notice-close')?.addEventListener('click', () => $('.notice')?.remove());

function statusClass(status) {
  if (status === 'Completed' || status === 'Protected' || status === 'Recorded') return 'completed';
  if (status === 'Pending') return 'pending';
  if (status === 'Processing') return 'progress-pill';
  if (status === 'Rejected') return 'high-pill';
  return 'neutral';
}

function initCharts() {
  if (!window.Chart) return;
  Chart.defaults.color = '#8f9ab1';
  Chart.defaults.font.family = "'DM Sans', sans-serif";
  const piiCanvas = $('#piiChart');
  const riskCanvas = $('#riskChart');
  if (piiCanvas) piiChart = new Chart(piiCanvas, {
    type: 'doughnut',
    data: { labels: ['Email', 'Phone', 'Names', 'IDs', 'Other'], datasets: [{ data: [0, 0, 0, 0, 0], backgroundColor: ['#9b7bff', '#55a7ff', '#f36fae', '#48d5e4', '#54d6a0'], borderWidth: 0 }] },
    options: { responsive: true, maintainAspectRatio: false, cutout: '70%', plugins: { legend: { display: false } } }
  });
  if (riskCanvas) riskChart = new Chart(riskCanvas, {
    type: 'doughnut',
    data: { labels: ['High / Critical', 'Moderate', 'Low'], datasets: [{ data: [0, 0, 0], backgroundColor: ['#fa668f', '#f5b85c', '#54d6a0'], borderWidth: 0 }] },
    options: { responsive: true, maintainAspectRatio: false, cutout: '76%', plugins: { legend: { display: false } } }
  });
}

function categoryValues(counts = {}) {
  const entries = Object.entries(counts);
  const total = (pattern) => entries.filter(([name]) => pattern.test(name)).reduce((sum, [, count]) => sum + Number(count || 0), 0);
  const email = total(/email/i);
  const phone = total(/phone/i);
  const names = total(/name/i);
  const ids = total(/aadhaar|pan|id/i);
  const used = email + phone + names + ids;
  const all = entries.reduce((sum, [, count]) => sum + Number(count || 0), 0);
  return [email, phone, names, ids, Math.max(0, all - used)];
}

async function refreshDashboard() {
  try {
    const data = await apiRequest('/api/dashboard');
    dashboardCache = data;
    const stats = data.stats || {};
    $('#statFiles').textContent = stats.filesScanned ?? 0;
    $('#statPii').textContent = stats.piiItems ?? 0;
    $('#statHigh').textContent = String(stats.highRiskFiles ?? 0).padStart(2, '0');
    $('#statMasked').textContent = stats.filesMasked ?? 0;
    $('#totalRequests').textContent = stats.totalRequests ?? 0;
    $('#pendingRequests').textContent = stats.pendingRequests ?? 0;
    $('#completedRequests').textContent = stats.completedRequests ?? 0;
    $('#maskedFilesCount').textContent = stats.filesMasked ?? 0;

    if (piiChart) {
      piiChart.data.datasets[0].data = categoryValues(stats.categoryCounts || {});
      piiChart.update();
    }
    if (riskChart) {
      const levels = stats.riskLevels || {};
      const high = Number(levels.high || 0);
      const moderate = Number(levels.moderate || 0);
      const low = Number(levels.low || 0);
      const total = Number(stats.filesScanned || 0);
      riskChart.data.datasets[0].data = [high, moderate, low];
      riskChart.update();
      $('#riskHighCount').textContent = high;
      $('#riskMediumCount').textContent = moderate;
      $('#riskLowCount').textContent = low;
      const center = $('.donut-center strong');
      if (center) center.textContent = total;
    }
    if (data.latestRisk) renderRisk(data.latestRisk);
    const rows = (data.recent || []).map(item => `<tr><td>${escapeHTML(item.type)}</td><td>${escapeHTML(item.ref)}</td><td>${escapeHTML(formatDate(item.date))}</td><td><span class="status-pill ${statusClass(item.status)}">${escapeHTML(item.status)}</span></td></tr>`).join('');
    $('#recentActivity').innerHTML = rows || '<tr><td colspan="4">No activity recorded yet. Start by scanning a sample file.</td></tr>';
  } catch (error) {
    showToast(`Dashboard: ${error.message}`);
  }
}

const fileInput = $('#fileInput');
const dropZone = $('#dropZone');
function setSelectedFile(file) {
  if (!file) return;
  const extension = file.name.split('.').pop().toLowerCase();
  if (!['csv', 'txt'].includes(extension)) return showToast('Please select a CSV or TXT file.');
  if (file.size > 5 * 1024 * 1024) return showToast('File must be smaller than 5 MB.');
  selectedFile = file;
  $('#maskFileButton').disabled = true;
  $('#maskFileButton').textContent = 'Scan this file to enable masking';
  setMessage($('#maskMessage'), 'Scan a CSV file first to enable masking.');
  $('#fileName').textContent = file.name;
  $('#fileSize').textContent = `${(file.size / 1024).toFixed(1)} KB · Ready to scan`;
  $('#selectedFile').classList.add('show');
  setMessage($('#scanMessage'), '');
}
fileInput.addEventListener('change', event => setSelectedFile(event.target.files[0]));
['dragenter', 'dragover'].forEach(eventName => dropZone.addEventListener(eventName, event => {
  event.preventDefault(); dropZone.style.borderColor = '#a78bfa';
}));
['dragleave', 'drop'].forEach(eventName => dropZone.addEventListener(eventName, event => {
  event.preventDefault(); dropZone.style.borderColor = '';
}));
dropZone.addEventListener('drop', event => setSelectedFile(event.dataTransfer.files[0]));
$('#removeFile').addEventListener('click', () => {
  selectedFile = null; fileInput.value = ''; $('#selectedFile').classList.remove('show');
});

function renderScanResults(scan) {
  const counts = scan.summary?.counts || {};
  const chips = Object.entries(counts).map(([type, count]) => `<span class="result-chip">${escapeHTML(type)} <strong>${Number(count)}</strong></span>`).join('');
  const rows = (scan.findings || []).map((finding, index) => `<tr><td>${index + 1}</td><td>${escapeHTML(finding.type)}</td><td>${escapeHTML(finding.maskedExample || '—')}</td><td>${escapeHTML(finding.location || '—')}</td></tr>`).join('');
  $('#scanResults').innerHTML = `<div class="result-summary"><span class="result-chip">Total findings <strong>${scan.summary?.totalFindings ?? 0}</strong></span>${chips}</div>${rows ? `<div class="table-scroll"><table><thead><tr><th>#</th><th>CATEGORY</th><th>MASKED EXAMPLE</th><th>LOCATION</th></tr></thead><tbody>${rows}</tbody></table></div>` : '<div class="empty-state"><strong>No supported PII patterns detected</strong><p>This does not guarantee that the file contains no personal information.</p></div>'}<p class="disclaimer">Only masked examples are displayed. Pattern matches may include false positives or miss personal information.</p>`;
}

function renderRisk(analysis) {
  if (!analysis) return;
  const risk = analysis.risk || {};
  $('#riskScore').textContent = risk.score ?? 0;
  $('#riskLevel').textContent = risk.level || 'Unknown';
  $('#riskLevel').className = `status-pill ${risk.level === 'Critical' || risk.level === 'High' ? 'high-pill' : risk.level === 'Moderate' ? 'pending' : 'completed'}`;
  $('#riskProgress').style.width = `${Math.min(100, Number(risk.score || 0))}%`;
  $('#riskExplanation').textContent = risk.explanation || 'Risk score calculated from supported pattern matches.';
  $('#riskTotalFindings').textContent = risk.totalFindings ?? 0;
  $('#riskCategoryCount').textContent = `${risk.categoriesFound ?? 0} categories detected`;

  const exposure = analysis.exposureMap || [];
  $('#exposureList').innerHTML = exposure.length ? exposure.map(item => {
    const width = Math.max(5, Math.round((item.count / Math.max(...exposure.map(row => row.count), 1)) * 100));
    return `<div><span>${escapeHTML(item.location)}</span><div class="exposure-track"><i style="width:${width}%"></i></div><strong>${item.count}</strong><small>${item.categories.map(escapeHTML).join(' · ')}</small></div>`;
  }).join('') : '<div class="empty-state">No supported PII patterns were detected in the latest scan.</div>';
  $('#riskRecommendations').innerHTML = (analysis.recommendations || []).map((item, index) => `<div><span>${String(index + 1).padStart(2, '0')}</span><p><strong>Recommendation ${index + 1}</strong><small>${escapeHTML(item)}</small></p></div>`).join('');
  $('#riskLimitations').textContent = (analysis.limitations || []).join(' ');
  const mini = $('#riskMiniBars');
  const max = Math.max(1, ...(analysis.categories || []).map(item => item.count));
  mini.innerHTML = (analysis.categories || []).slice(0, 7).map(item => `<i title="${escapeHTML(item.category)}: ${item.count}" style="height:${Math.max(8, item.count / max * 100)}%"></i>`).join('') || '<small>No category data yet</small>';
}

$('#scanButton').addEventListener('click', async () => {
  if (!selectedFile) return setMessage($('#scanMessage'), 'Please choose a CSV or TXT file first.', true);
  const button = $('#scanButton');
  button.disabled = true;
  button.textContent = 'Scanning…';
  setMessage($('#scanMessage'), 'Uploading the file securely for in-memory processing…');
  $('#scanStatus').textContent = 'Scanning';
  $('#scanStatus').className = 'status-pill pending';
  try {
    const formData = new FormData();
    formData.append('file', selectedFile);
    const scan = await apiRequest('/api/scan', { method: 'POST', body: formData });
    lastScanFile = selectedFile;
    lastScanResult = scan;
    renderScanResults(scan);
    renderRisk(scan.riskAnalysis);
    $('#scanStatus').textContent = 'Scan completed';
    $('#scanStatus').className = 'status-pill completed';
    $('#maskFindingsCount').textContent = scan.summary?.totalFindings ?? 0;
    const maskButton = $('#maskFileButton');
    const isCsv = selectedFile.name.toLowerCase().endsWith('.csv');
    maskButton.disabled = !isCsv;
    maskButton.textContent = isCsv ? 'Mask latest scanned CSV →' : 'CSV required for file masking';
    setMessage($('#scanMessage'), `Scan completed. ${scan.summary?.totalFindings ?? 0} potential finding(s) detected.`);
    showToast('PII scan completed');
    await refreshDashboard();
  } catch (error) {
    $('#scanStatus').textContent = 'Scan failed';
    $('#scanStatus').className = 'status-pill high-pill';
    setMessage($('#scanMessage'), error.message, true);
  } finally {
    button.disabled = false;
    button.innerHTML = 'Start PII scan <span>→</span>';
  }
});

$('#maskFileButton').addEventListener('click', async () => {
  if (!lastScanFile || !lastScanResult) return setMessage($('#maskMessage'), 'Scan a CSV file first.', true);
  if (!lastScanFile.name.toLowerCase().endsWith('.csv')) return setMessage($('#maskMessage'), 'File masking currently supports CSV only.', true);
  const button = $('#maskFileButton');
  button.disabled = true;
  button.textContent = 'Masking…';
  try {
    const formData = new FormData();
    formData.append('file', lastScanFile);
    formData.append('findings', JSON.stringify(lastScanResult.findings || []));
    formData.append('mode', $('#maskMode').value);
    const response = await fetch('/api/mask/file', { method: 'POST', body: formData });
    const result = await response.json();
    if (!response.ok || !result.success) throw new Error(result.error || 'Masking failed.');
    const blob = new Blob([result.maskedContent], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `privacyguard_${$('#maskMode').value}_${lastScanFile.name}`;
    document.body.appendChild(link); link.click(); link.remove(); URL.revokeObjectURL(url);
    setMessage($('#maskMessage'), `Protected copy downloaded. ${result.totalMasked} finding(s) were processed.`);
    showToast('Masked CSV downloaded');
    await refreshDashboard();
    await refreshAudit();
  } catch (error) {
    setMessage($('#maskMessage'), error.message, true);
  } finally {
    button.disabled = false;
    button.textContent = 'Mask latest scanned CSV →';
  }
});

$('#newRequestBtn').addEventListener('click', () => {
  $('#requestFormPanel').scrollIntoView({ behavior: 'smooth', block: 'center' });
  $('#requesterName').focus();
});

function renderRequests(requests) {
  $('#requestTable').innerHTML = requests.length ? requests.map(item => `<tr>
    <td>${escapeHTML(item.request_id)}</td>
    <td><strong>${escapeHTML(item.request_type)}</strong><small class="email">${escapeHTML(item.requester_name)} · ${escapeHTML(item.requester_email)}</small></td>
    <td>${escapeHTML(formatDate(item.created_at))}</td>
    <td><select class="filter-select request-status" data-request-id="${escapeHTML(item.request_id)}" aria-label="Update status for ${escapeHTML(item.request_id)}">
      ${['Pending', 'Processing', 'Completed', 'Rejected'].map(status => `<option ${item.status === status ? 'selected' : ''}>${status}</option>`).join('')}
    </select></td></tr>`).join('') : '<tr><td colspan="4">No deletion requests have been submitted yet.</td></tr>';
  $$('.request-status').forEach(select => select.addEventListener('change', async () => {
    const requestId = select.dataset.requestId;
    select.disabled = true;
    try {
      await apiRequest(`/api/requests/${encodeURIComponent(requestId)}`, {
        method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ status: select.value, actor: 'Workspace Admin' })
      });
      showToast('Request status updated');
      await refreshRequests(); await refreshAudit(); await refreshDashboard();
    } catch (error) {
      showToast(error.message); await refreshRequests();
    }
  }));
}

async function refreshRequests() {
  try {
    const requests = await apiRequest('/api/requests');
    renderRequests(requests);
    const counts = requests.reduce((result, item) => { result[item.status] = (result[item.status] || 0) + 1; return result; }, {});
    $('#totalRequests').textContent = requests.length;
    $('#pendingRequests').textContent = counts.Pending || 0;
    $('#completedRequests').textContent = counts.Completed || 0;
  } catch (error) { showToast(`Requests: ${error.message}`); }
}

$('#requestForm').addEventListener('submit', async event => {
  event.preventDefault();
  const button = $('button[type="submit"]', event.currentTarget);
  button.disabled = true;
  const body = {
    requester_name: $('#requesterName').value,
    requester_email: $('#requesterEmail').value,
    request_type: $('#requestType').value,
    description: $('#requestDescription').value
  };
  try {
    const result = await apiRequest('/api/requests', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body)
    });
    setMessage($('#requestMessage'), `Request created: ${result.request_id}. Status: ${result.status}.`);
    event.currentTarget.reset();
    showToast('Deletion request saved');
    await refreshRequests(); await refreshAudit(); await refreshDashboard();
  } catch (error) {
    setMessage($('#requestMessage'), error.message, true);
  } finally { button.disabled = false; }
});

function auditDescription(log) {
  const meta = log.metadata || {};
  const descriptions = {
    FILE_SCANNED: `PII scan completed · ${meta.totalFindings ?? 0} finding(s) · risk ${meta.riskLevel || 'not calculated'}`,
    FILE_MASKED: `Protected CSV copy generated · ${meta.totalMasked ?? 0} finding(s) · ${meta.mode || 'partial'} mode`,
    FINDINGS_MASKED: `Masked finding examples · ${meta.totalMasked ?? 0} item(s)`,
    REQUEST_CREATED: 'A deletion request was submitted for tracking. No external data was automatically deleted.',
    STATUS_UPDATED: log.details || 'Request status updated.'
  };
  return descriptions[log.action] || log.details || log.action;
}

async function refreshAudit() {
  try {
    const logs = await apiRequest('/api/audit-logs');
    const filter = $('#auditFilter').value;
    const filtered = logs.filter(log => {
      if (filter === 'all') return true;
      if (filter === 'Scan') return log.action.includes('SCAN');
      if (filter === 'Mask') return log.action.includes('MASK');
      if (filter === 'Request') return log.action.includes('REQUEST') || log.action.includes('STATUS');
      return true;
    });
    $('#auditTable').innerHTML = filtered.map(log => {
      const labels = { FILE_SCANNED: 'File scanned', FILE_MASKED: 'Data masked', FINDINGS_MASKED: 'Findings masked', REQUEST_CREATED: 'Request submitted', STATUS_UPDATED: 'Request status updated' };
      const meta = log.metadata || {};
      return `<tr><td>${escapeHTML(labels[log.action] || log.action)}</td><td>${escapeHTML(auditDescription(log))}</td><td>${escapeHTML(meta.fileName || log.request_id || 'Workspace')}</td><td>${escapeHTML(formatDate(log.created_at))}</td></tr>`;
    }).join('') || '<tr><td colspan="4">No matching audit activity found.</td></tr>';
  } catch (error) { showToast(`Audit logs: ${error.message}`); }
}
$('#auditFilter').addEventListener('change', refreshAudit);

async function initialize() {
  initCharts();
  try {
    await apiRequest('/api/health');
    await Promise.all([refreshDashboard(), refreshRequests(), refreshAudit()]);
  } catch (error) {
    showToast(`Cannot connect to PrivacyGuard server: ${error.message}`);
  }
}

initialize();
