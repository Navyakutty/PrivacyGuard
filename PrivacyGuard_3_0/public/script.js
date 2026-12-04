const API = '';
const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

let selectedFile = null;
let lastScanFile = null;
let lastScanResult = null;
let piiChart = null;
let riskChart = null;
let riskBarChart = null;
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
  const names = { dashboard:'Dashboard', scanner:'PII Scanner', risk:'Risk Analyzer', masking:'Data Masking', requests:'Deletion Requests', audit:'Audit Logs', alerts:'Exposure Alerts', heatmap:'Risk Heatmap', reports:'Security Reports', assistant:'Privacy Assistant', notifications:'Notifications',history:'Scan History',exports:'Export Center',themes:'Themes',incidents:'Incident Response',profile:'My Profile',security:'Account Security',admin:'Admin Dashboard' };
  $('#pageCrumb').textContent = names[page] || 'Dashboard';
  $('#sidebar').classList.remove('open');
  window.scrollTo({ top: 0, behavior: 'smooth' });
  if (page === 'requests') refreshRequests();
  if (page === 'audit') refreshAudit();
  if (page === 'dashboard') refreshDashboard();
  if (['alerts','heatmap','reports','assistant'].includes(page)) loadFeaturePage(page);
  if(page==='incidents') loadIncidents().catch(e=>showToast(e.message)); if(page==='notifications') loadNotifications(); if(page==='history') loadHistory(); if(page==='themes') loadThemesPreference(); if(page==='profile'||page==='security') loadProfileSecurity(); if(page==='admin') loadAdmin();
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
  if (piiChart) { piiChart.destroy(); piiChart = null; }
  if (riskChart) { riskChart.destroy(); riskChart = null; }
  if (riskBarChart) { riskBarChart.destroy(); riskBarChart = null; }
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
  const riskBarCanvas=$('#riskBarChart');
  if(riskBarCanvas) riskBarChart=new Chart(riskBarCanvas,{type:'bar',data:{labels:['Critical / High','Moderate','Low'],datasets:[{label:'Scans',data:[0,0,0],backgroundColor:['#f43f5e','#f59e0b','#10b981'],borderRadius:8,maxBarThickness:44}]},options:{responsive:true,maintainAspectRatio:false,plugins:{legend:{display:false}},scales:{x:{grid:{display:false}},y:{beginAtZero:true,ticks:{precision:0},grid:{color:'rgba(140,150,170,.15)'}}}}});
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
    const compliance = $('#statCompliance'); if (compliance) compliance.textContent = stats.latestComplianceScore == null ? '—' : `${stats.latestComplianceScore}`;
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
      if(riskBarChart){riskBarChart.data.datasets[0].data=[high,moderate,low];riskBarChart.update();}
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
  const complianceNode = $('#riskComplianceScore'); if (complianceNode) complianceNode.textContent = Math.max(0, 100 - Number(risk.score || 0));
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
    if (lastScanResult.scanId) formData.append('scanId', String(lastScanResult.scanId));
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


let currentUser = null;
let currentThemeFamily = 'violet';

function applyTheme(theme, family = currentThemeFamily) {
  const selected = theme === 'light' ? 'light' : 'dark';
  currentThemeFamily = ['violet','ocean','emerald','crimson','graphite','aurora','cyber','sunset','arctic','royal'].includes(family) ? family : 'violet';
  document.body.dataset.theme = selected;
  document.body.dataset.themeFamily = currentThemeFamily;
  $$('.theme-mode').forEach(button => button.classList.toggle('active', button.dataset.mode === selected));
  $$('.theme-card').forEach(button => button.classList.toggle('selected', button.dataset.family === currentThemeFamily));
  const preview = $('#themePreviewTitle');
  if (preview) preview.textContent = ({violet:selected==='dark'?'Midnight Violet':'Lavender',ocean:selected==='dark'?'Ocean Blue':'Sky Blue',emerald:selected==='dark'?'Emerald':'Mint',crimson:selected==='dark'?'Crimson':'Rose',graphite:selected==='dark'?'Graphite':'Silver',aurora:'Aurora',cyber:'Cyber Neon',sunset:'Sunset',arctic:'Arctic',royal:'Royal'})[currentThemeFamily];
  const toggle = $('#themeToggle');
  if (toggle) { toggle.textContent = selected === 'dark' ? '☼' : '☾'; toggle.title = `Switch to ${selected === 'dark' ? 'light' : 'dark'} theme`; }
  const accent=getComputedStyle(document.body).getPropertyValue('--accent').trim()||'#9b70ff';
  const accent2=getComputedStyle(document.body).getPropertyValue('--accent2').trim()||'#c084fc';
  const chartPalette=[accent,accent2,'#f472b6','#38bdf8','#34d399'];
  if (piiChart) { piiChart.options.plugins.legend.labels.color = selected === 'dark' ? '#d5d9e6' : '#596277'; piiChart.data.datasets[0].backgroundColor=chartPalette; piiChart.update(); }
  if (riskChart) { riskChart.options.plugins.legend.labels.color = selected === 'dark' ? '#d5d9e6' : '#596277'; riskChart.data.datasets[0].backgroundColor=[accent,'#f5b85c','#34d399']; riskChart.update(); }
  if(riskBarChart){riskBarChart.data.datasets[0].backgroundColor=[accent,accent2,'#34d399'];riskBarChart.update();}
}

function switchAuthTab(tab) {
  const isLogin = tab === 'login';
  $('#loginPane').hidden = !isLogin;
  $('#registerPane').hidden = isLogin;
  if($('#forgotPane')) $('#forgotPane').hidden = true;
  $$('[data-auth-tab]').forEach(button => button.classList.toggle('active', button.dataset.authTab === tab));
}

$$('[data-auth-tab]').forEach(button => button.addEventListener('click', () => switchAuthTab(button.dataset.authTab)));

async function enterWorkspace(user, theme, family = 'violet') {
  currentUser = user;
  $('#authScreen').hidden = true;
  $('#appShell').hidden = false;
  $('#greetingName').textContent = `${user.name.split(' ')[0]}.`;
  const initials=user.name.split(/\s+/).map(x=>x[0]).join('').slice(0,2).toUpperCase();
  $('#topAvatar').textContent=initials;$('#sidebarAvatar').textContent=initials;
  if(user.avatarPath){$('#topAvatar').innerHTML=`<img src="${escapeHTML(user.avatarPath)}" alt="Profile">`;$('#sidebarAvatar').innerHTML=`<img src="${escapeHTML(user.avatarPath)}" alt="Profile">`;$('#profileAvatarPreview').src=user.avatarPath;}

  const profileName = $('.profile strong');
  const profileCaption = $('.profile small');
  if (profileName) profileName.textContent = user.name;
  if (profileCaption) profileCaption.textContent = user.email;
  applyTheme(theme || 'dark', family);
  const adminLink = $('.admin-only'); if (adminLink) adminLink.hidden = user.role !== 'admin';
  $('#profileName').value = user.name; $('#profileEmail').value = user.email; $('#profileCreated').value = formatDate(user.createdAt); $('#profileRole').value = user.role || 'user';
  initCharts();
  applyTheme(theme || 'dark', family);
  await Promise.all([refreshDashboard(), refreshRequests(), refreshAudit()]);
}

$('#loginForm').addEventListener('submit', async event => {
  event.preventDefault();
  const button = $('button[type="submit"]', event.currentTarget);
  button.disabled = true;
  setMessage($('#loginMessage'), 'Signing in…');
  try {
    const credentials = {email:$('#loginEmail').value,password:$('#loginPassword').value};
    let result = await apiRequest('/api/auth/login', {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(credentials)});
    if (result.requiresMfa) {
      const code = window.prompt('Two-factor authentication is enabled. Enter your 6-digit authenticator code or an unused recovery code:');
      if (!code) throw new Error('Two-factor verification was cancelled.');
      result = await apiRequest('/api/auth/login', {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({...credentials,mfaCode:code})});
      if (result.requiresMfa || !result.success) throw new Error(result.error || 'Two-factor verification failed.');
    }
    await enterWorkspace(result.user, result.theme, result.themeFamily);
  } catch (error) { setMessage($('#loginMessage'), error.message, true); }
  finally { button.disabled = false; }
});

$('#registerForm').addEventListener('submit', async event => {
  event.preventDefault();
  const password=$('#registerPassword').value;
  if(password!==$('#registerConfirm').value) return setMessage($('#registerMessage'),'Passwords do not match.',true);
  const button=$('button[type="submit"]',event.currentTarget);button.disabled=true;setMessage($('#registerMessage'),'Creating your account…');
  try {
    const payload={name:$('#registerName').value,email:$('#registerEmail').value,password,recoveryQuestion:$('#registerRecoveryQuestion').value,recoveryAnswer:$('#registerRecoveryAnswer').value};
    const result=await apiRequest('/api/auth/register',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});
    await enterWorkspace(result.user,result.theme,result.themeFamily);showToast('Your PrivacyGuard account is ready.');
  } catch(error){setMessage($('#registerMessage'),error.message,true);}
  finally{button.disabled=false;}
});
$('#forgotPasswordButton')?.addEventListener('click',()=>{$('#loginPane').hidden=true;$('#registerPane').hidden=true;$('#forgotPane').hidden=false;$('#resetForm').hidden=true;$('#forgotForm').hidden=false;setMessage($('#forgotMessage'),'');});
$('#backToLogin')?.addEventListener('click',()=>{ $('#forgotPane').hidden=true;$('#loginPane').hidden=false; });
$('#forgotForm')?.addEventListener('submit',async e=>{
  e.preventDefault();
  try{
    const d=await apiRequest('/api/auth/password/recovery-question',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({email:$('#forgotEmail').value})});
    $('#recoveryQuestionDisplay').value=d.recoveryQuestion;
    $('#resetForm').hidden=false;
    $('#resetRecoveryAnswer').focus();
    setMessage($('#forgotMessage'),'Recovery question found. Enter your answer and choose a new password.');
  }catch(err){setMessage($('#forgotMessage'),err.message,true);$('#resetForm').hidden=true;}
});
$('#resetForm')?.addEventListener('submit',async e=>{
  e.preventDefault();
  try{
    const d=await apiRequest('/api/auth/password/reset',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({email:$('#forgotEmail').value,recoveryAnswer:$('#resetRecoveryAnswer').value,newPassword:$('#resetPassword').value})});
    setMessage($('#resetMessage'),d.message);$('#resetForm').reset();$('#resetForm').hidden=true;$('#forgotForm').reset();
  }catch(err){setMessage($('#resetMessage'),err.message,true);}
});

$('#logoutButton').addEventListener('click', async () => {
  try { await apiRequest('/api/auth/logout', {method:'POST'}); } catch (_) {}
  currentUser = null;
  $('#appShell').hidden = true;
  $('#authScreen').hidden = false;
  $('#loginForm').reset();
  $('#registerForm').reset();
  switchAuthTab('login');
});

$('#themeToggle').addEventListener('click', async () => {
  const next = document.body.dataset.theme === 'dark' ? 'light' : 'dark';
  applyTheme(next);
  try { await apiRequest('/api/preferences',{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({theme:next,themeFamily:currentThemeFamily})}); }
  catch (error) { showToast(`Theme preference: ${error.message}`); }
});

function renderFeatureError(element, message) {
  if (element) element.innerHTML = `<div class="empty-state">${escapeHTML(message)}</div>`;
}

async function loadAlerts() {
  const data = await apiRequest('/api/alerts');
  const host = $('#alertsList');
  host.innerHTML = data.alerts.length ? data.alerts.map(alert => `<div class="feature-row"><div class="feature-copy"><strong>${escapeHTML(alert.title)} <span class="status-pill ${alert.severity === 'Critical' || alert.severity === 'High' ? 'high-pill' : 'pending'}">${escapeHTML(alert.severity)}</span></strong><p>${escapeHTML(alert.message)}</p><small>${escapeHTML(formatDate(alert.created_at))} · ${alert.is_read ? 'Read' : 'Unread'}</small></div>${alert.is_read ? '' : `<button data-alert-read="${alert.id}">Mark read</button>`}</div>`).join('') : '<div class="empty-state">No exposure alerts yet. A High or Critical scan will generate an alert.</div>';
  $$('[data-alert-read]').forEach(button => button.addEventListener('click', async () => { await apiRequest(`/api/alerts/${button.dataset.alertRead}/read`,{method:'PATCH'}); loadAlerts(); }));
}

async function loadHeatmap() {
  const data = await apiRequest('/api/heatmap');
  const host = $('#heatmapGrid');
  if (!data.heatmap.length) return renderFeatureError(host,'No scan exposure data yet. Scan a CSV or TXT file first.');
  host.innerHTML = `<p class="disclaimer">Latest scan: ${escapeHTML(data.scan.fileName)} · ${escapeHTML(formatDate(data.scan.createdAt))}</p>` + data.heatmap.map(cell => `<div class="heat-cell ${String(cell.severity).toLowerCase()}"><small>${escapeHTML(cell.severity)} exposure</small><strong>${Number(cell.count)} finding(s)</strong><b>${escapeHTML(cell.location)}</b><small>${(cell.categories||[]).map(escapeHTML).join(' · ')}</small></div>`).join('');
}

async function loadReports() {
  const data = await apiRequest('/api/scans');
  const host = $('#reportsTable');
  host.innerHTML = data.scans.length ? data.scans.map(scan => `<tr><td>${escapeHTML(scan.file_name)}</td><td>${scan.total_findings}</td><td>${escapeHTML(scan.risk.risk?.level || '—')}</td><td>${escapeHTML(formatDate(scan.created_at))}</td><td><button class="small-action" data-report="${scan.id}">Download PDF</button></td></tr>`).join('') : '<tr><td colspan="5">No scans yet. Scan a synthetic sample file to create a report.</td></tr>';
  $$('[data-report]').forEach(button => button.addEventListener('click', async () => {
    button.disabled = true;
    try {
      const response = await fetch(`/api/reports/${button.dataset.report}`);
      if (!response.ok) { const payload = await response.json(); throw new Error(payload.error || 'Report download failed.'); }
      const blob = await response.blob(); const url = URL.createObjectURL(blob);
      const link = document.createElement('a'); link.href=url; link.download=`privacyguard-report-${button.dataset.report}.pdf`; document.body.appendChild(link); link.click(); link.remove(); URL.revokeObjectURL(url);
    } catch(error) { showToast(error.message); } finally { button.disabled=false; }
  }));
}

function addAssistantMessage(message, who) {
  const item = document.createElement('div'); item.className = `assistant-message ${who || ''}`; item.textContent = message;
  $('#assistantMessages').appendChild(item); $('#assistantMessages').scrollTop = $('#assistantMessages').scrollHeight;
}
$('#assistantForm').addEventListener('submit', async event => {
  event.preventDefault();
  const input = $('#assistantInput'); const question = input.value.trim(); if (!question) return;
  addAssistantMessage(question,'user'); input.value='';
  try { const result = await apiRequest('/api/assistant',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({message:question})}); addAssistantMessage(result.answer,''); }
  catch(error) { addAssistantMessage(error.message,''); }
});



async function loadFeaturePage(page) {
  try {
    if (page === 'alerts') await loadAlerts();
    if (page === 'heatmap') await loadHeatmap();
    if (page === 'reports') await loadReports();
  } catch(error) { showToast(`${page}: ${error.message}`); }
}


// PrivacyGuard 3.0 workspace tools.
function downloadBlob(blob,name) {
  const url=URL.createObjectURL(blob); const a=document.createElement('a'); a.href=url; a.download=name; a.click(); URL.revokeObjectURL(url);
}
async function loadNotifications() {
  const data=await apiRequest('/api/notifications');
  $('#notificationList').innerHTML=data.notifications.length?data.notifications.map(n=>`<div class="feature-row ${n.is_read?'read':''}"><div><strong>${escapeHTML(n.title)}</strong><p>${escapeHTML(n.message)}</p><small>${escapeHTML(n.category)} · ${escapeHTML(formatDate(n.created_at))}</small></div>${n.is_read?'<span class="status-pill neutral">Read</span>':`<button class="small-action" data-notification-read="${n.id}">Mark read</button>`}</div>`).join(''):'<div class="empty-state">You are all caught up. New scan and exposure notifications will appear here.</div>';
  $$('[data-notification-read]').forEach(b=>b.addEventListener('click',async()=>{await apiRequest(`/api/notifications/${b.dataset.notificationRead}/read`,{method:'PATCH'});loadNotifications();}));
}
async function loadHistory() {
  const data=await apiRequest('/api/scans'); const query=($('#historySearch').value||'').toLowerCase();
  const rows=data.scans.filter(x=>x.file_name.toLowerCase().includes(query));
  $('#historyTable').innerHTML=rows.length?rows.map(x=>`<tr><td>${escapeHTML(x.file_name)}</td><td>${x.total_findings}</td><td>${x.compliance_score}/100</td><td>${escapeHTML((JSON.parse(x.risk_json||'{}').risk||{}).level||'—')}</td><td>${escapeHTML(formatDate(x.created_at))}</td></tr>`).join(''):'<tr><td colspan="5">No matching scans found.</td></tr>';
}
async function loadProfileSecurity() {
  const [profile,sessions,activity]=await Promise.all([apiRequest('/api/profile'),apiRequest('/api/account/sessions'),apiRequest('/api/account/login-activity')]);
  const user=profile.user; $('#profileName').value=user.name;$('#profileEmail').value=user.email;$('#accountRecoveryQuestion').value=user.recoveryQuestion||'';if(user.avatarPath)$('#profileAvatarPreview').src=user.avatarPath;$('#profileCreated').value=formatDate(user.createdAt);$('#profileRole').value=user.role;
  $('#mfaStatus').textContent=user.mfaEnabled?'Enabled':'Not enabled';$('#mfaStatus').className=`status-pill ${user.mfaEnabled?'completed':'neutral'}`;
  $('#mfaSetup').hidden=!!user.mfaEnabled;$('#mfaDisablePanel').hidden=!user.mfaEnabled;
  $('#sessionList').innerHTML=sessions.sessions.map(x=>`<div class="feature-row"><div><strong>${x.current?'Current session':'Other session'}</strong><p>Created ${escapeHTML(formatDate(x.created_at))} · Expires ${escapeHTML(formatDate(x.expires_at))}</p></div>${x.current?'<span class="status-pill completed">This device</span>':`<button class="small-action" data-revoke-session="${x.id}">Revoke</button>`}</div>`).join('')||'<div class="empty-state">No active sessions found.</div>';
  $$('[data-revoke-session]').forEach(b=>b.addEventListener('click',async()=>{await apiRequest(`/api/account/sessions/${b.dataset.revokeSession}`,{method:'DELETE'});loadProfileSecurity();}));
  $('#loginActivityList').innerHTML=activity.attempts.length?activity.attempts.map(a=>`<div class="feature-row"><div><strong>${a.success?'Successful sign-in':'Unsuccessful sign-in'}</strong><p>${escapeHTML(formatDate(a.created_at))}</p></div><span class="status-pill ${a.success?'completed':'high-pill'}">${a.success?'Success':'Failed'}</span></div>`).join(''):'<div class="empty-state">No recent login activity recorded.</div>';
}
async function loadAdmin() {
  if(currentUser?.role!=='admin') return;
  const [overview,users]=await Promise.all([apiRequest('/api/admin/overview'),apiRequest('/api/admin/users')]);
  $('#adminStats').innerHTML=Object.entries(overview.stats).map(([k,v])=>`<article class="stat-card"><div class="stat-top"><span>${escapeHTML(k)}</span></div><div class="stat-value">${v}</div></article>`).join('');
  $('#adminUsers').innerHTML=users.users.map(u=>`<tr><td>${escapeHTML(u.name)}</td><td>${escapeHTML(u.email)}</td><td><select class="filter-select" data-user-role="${u.id}" ${u.id===currentUser.id?'disabled':''}><option value="user" ${u.role==='user'?'selected':''}>User</option><option value="admin" ${u.role==='admin'?'selected':''}>Admin</option></select></td><td>${u.mfa_enabled?'Enabled':'Off'}</td><td>${escapeHTML(formatDate(u.created_at))}</td></tr>`).join('');
  $$('[data-user-role]').forEach(sel=>sel.addEventListener('change',async()=>{try{await apiRequest(`/api/admin/users/${sel.dataset.userRole}/role`,{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify({role:sel.value})});showToast('User role updated.');}catch(e){showToast(e.message);loadAdmin();}}));
}
async function loadThemesPreference() {
  const pref=await apiRequest('/api/preferences');applyTheme(pref.theme,pref.themeFamily);
}
$('#historySearch')?.addEventListener('input',()=>loadHistory().catch(e=>showToast(e.message)));
$('#refreshNotifications')?.addEventListener('click',()=>loadNotifications().catch(e=>showToast(e.message)));
$$('[data-mode]').forEach(b=>b.addEventListener('click',async()=>{applyTheme(b.dataset.mode,currentThemeFamily);try{await apiRequest('/api/preferences',{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({theme:b.dataset.mode,themeFamily:currentThemeFamily})});}catch(e){showToast(e.message);}}));
$$('[data-family]').forEach(b=>b.addEventListener('click',async()=>{applyTheme(document.body.dataset.theme,b.dataset.family);try{await apiRequest('/api/preferences',{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({theme:document.body.dataset.theme,themeFamily:currentThemeFamily})});}catch(e){showToast(e.message);}}));
$('#profileForm')?.addEventListener('submit',async e=>{e.preventDefault();try{const d=await apiRequest('/api/profile',{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({name:$('#profileName').value,email:$('#profileEmail').value})});currentUser=d.user;$('#greetingName').textContent=`${d.user.name.split(' ')[0]}.`;$('.profile strong').textContent=d.user.name;$('.profile small').textContent=d.user.email;setMessage($('#profileMessage'),'Profile updated.');showToast('Profile saved.');}catch(err){setMessage($('#profileMessage'),err.message,true);}});
$('#accountRecoveryForm')?.addEventListener('submit',async e=>{e.preventDefault();try{const d=await apiRequest('/api/account/recovery-question',{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({currentPassword:$('#recoveryCurrentPassword').value,recoveryQuestion:$('#accountRecoveryQuestion').value,recoveryAnswer:$('#accountRecoveryAnswer').value})});e.currentTarget.reset();setMessage($('#accountRecoveryMessage'),d.message);showToast('Recovery question saved.');}catch(err){setMessage($('#accountRecoveryMessage'),err.message,true);}});
$('#deleteAccountButton')?.addEventListener('click',async()=>{if(!window.confirm('Delete your PrivacyGuard account and all associated workspace records? This cannot be undone.'))return;try{await apiRequest('/api/account',{method:'DELETE',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:$('#deleteAccountPassword').value})});currentUser=null;$('#appShell').hidden=true;$('#authScreen').hidden=false;$('#deleteAccountPassword').value='';switchAuthTab('login');showToast('Account deleted.');}catch(e){showToast(e.message);}});
$('#passwordForm')?.addEventListener('submit',async e=>{e.preventDefault();try{const d=await apiRequest('/api/account/password',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({currentPassword:$('#currentPassword').value,newPassword:$('#newPassword').value})});e.currentTarget.reset();setMessage($('#passwordMessage'),d.message);}catch(err){setMessage($('#passwordMessage'),err.message,true);}});
$('#mfaSetup')?.addEventListener('click',async()=>{try{const d=await apiRequest('/api/mfa/setup',{method:'POST'});$('#mfaSecret').textContent=d.secret;$('#mfaSetupPanel').hidden=false;}catch(e){showToast(e.message);}});
$('#mfaEnable')?.addEventListener('click',async()=>{try{const d=await apiRequest('/api/mfa/enable',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({code:$('#mfaCode').value})});$('#recoveryCodes').textContent=d.recoveryCodes.join('\\n');$('#recoveryPanel').hidden=false;$('#mfaSetupPanel').hidden=true;loadProfileSecurity();showToast('Two-factor authentication enabled. Save your recovery codes.');}catch(e){showToast(e.message);}});
$('#mfaDisable')?.addEventListener('click',async()=>{try{await apiRequest('/api/mfa/disable',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:$('#mfaDisablePassword').value})});$('#mfaDisablePassword').value='';loadProfileSecurity();showToast('Two-factor authentication disabled.');}catch(e){showToast(e.message);}});
$$('[data-export]').forEach(b=>b.addEventListener('click',async()=>{try{const r=await fetch(`/api/exports/${b.dataset.export}`);if(!r.ok){const d=await r.json();throw new Error(d.error||'Export failed.');}downloadBlob(await r.blob(),`privacyguard-${b.dataset.export}.csv`);}catch(e){showToast(e.message);}}));
$$('[data-export-pdf]').forEach(b=>b.addEventListener('click',async()=>{try{const r=await fetch(`/api/exports/${b.dataset.exportPdf}?format=pdf`);if(!r.ok){const d=await r.json();throw new Error(d.error||'Export failed.');}downloadBlob(await r.blob(),`privacyguard-${b.dataset.exportPdf}.pdf`);}catch(e){showToast(e.message);}}));



const INCIDENT_STAGES = ['Open','Investigating','Contained','Resolved'];
let incidentCache = [];
function renderIncidents() {
  const status = $('#incidentStatusFilter')?.value || 'all';
  const severity = $('#incidentSeverityFilter')?.value || 'all';
  const active = incidentCache.filter(x => x.status !== 'Resolved').length;
  const resolved = incidentCache.length - active;
  $('#incidentTotal').textContent = incidentCache.length;
  $('#incidentActive').textContent = active;
  $('#incidentResolved').textContent = resolved;
  const rows = incidentCache.filter(x => (status === 'all' || x.status === status) && (severity === 'all' || x.severity === severity));
  $('#incidentList').innerHTML = rows.length ? rows.map(x => {
    const step = INCIDENT_STAGES.indexOf(x.status);
    const severityClass = x.severity.toLowerCase();
    return `<article class="incident-card">
      <div class="incident-card-top"><div class="incident-title-wrap"><h4>${escapeHTML(x.title)}</h4><div class="incident-meta"><span class="incident-severity ${severityClass}">${escapeHTML(x.severity)} severity</span><span>Created ${escapeHTML(formatDate(x.created_at))}</span></div></div>
      <label class="incident-status-control">Current status<select data-incident-status="${x.id}" aria-label="Update status for ${escapeHTML(x.title)}">${INCIDENT_STAGES.map(v=>`<option value="${v}" ${x.status===v?'selected':''}>${v}</option>`).join('')}</select></label></div>
      ${x.description ? `<p class="incident-description">${escapeHTML(x.description)}</p>` : '<p class="incident-description muted">No description was added.</p>'}
      <div class="incident-lifecycle" aria-label="Incident progress">${INCIDENT_STAGES.map((stage,index)=>`<div class="incident-stage ${index<=step?'reached':''}"><i></i><span>${stage}</span></div>`).join('')}</div>
      <div class="incident-updated">Last updated: ${escapeHTML(formatDate(x.updated_at || x.created_at))}</div>
    </article>`;
  }).join('') : `<div class="empty-state"><strong>${incidentCache.length ? 'No incidents match these filters' : 'No incidents yet'}</strong><p>${incidentCache.length ? 'Change a filter to see other records.' : 'Use “Report a new incident” above to create your first record.'}</p></div>`;
  $$('[data-incident-status]').forEach(el=>el.addEventListener('change',async()=>{
    const previous = incidentCache.find(x=>String(x.id)===el.dataset.incidentStatus)?.status;
    el.disabled = true;
    try {
      await apiRequest(`/api/incidents/${el.dataset.incidentStatus}`,{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify({status:el.value})});
      await loadIncidents(); showToast('Incident status updated and recorded in Audit Logs.');
    } catch(e) { if(previous) el.value=previous; el.disabled=false; showToast(e.message); }
  }));
}
async function loadIncidents() {
  const d = await apiRequest('/api/incidents');
  incidentCache = Array.isArray(d.incidents) ? d.incidents : [];
  renderIncidents();
}
$('#incidentForm')?.addEventListener('submit',async e=>{
  e.preventDefault();
  const button=$('#createIncidentButton');
  button.disabled=true; button.textContent='Creating…';
  try {
    await apiRequest('/api/incidents',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({title:$('#incidentTitle').value.trim(),severity:$('#incidentSeverity').value,description:$('#incidentDescription').value.trim()})});
    e.currentTarget.reset(); $('#incidentSeverity').value='Medium';
    await loadIncidents(); showToast('Incident created. You can now track its response status.');
  } catch(err) { showToast(err.message); }
  finally { button.disabled=false; button.textContent='Create incident'; }
});
$('#refreshIncidents')?.addEventListener('click',()=>loadIncidents().then(()=>showToast('Incident register refreshed.')).catch(e=>showToast(e.message)));
$('#incidentStatusFilter')?.addEventListener('change',renderIncidents);
$('#incidentSeverityFilter')?.addEventListener('change',renderIncidents);

$('#profileAvatarInput')?.addEventListener('change',async e=>{const file=e.target.files[0];if(!file)return;if(file.size>2*1024*1024){showToast('Image must be 2 MB or smaller.');return;}const fd=new FormData();fd.append('avatar',file);try{const d=await apiRequest('/api/profile/avatar',{method:'POST',body:fd});$('#profileAvatarPreview').src=d.avatarPath;$('#topAvatar').innerHTML=`<img src="${escapeHTML(d.avatarPath)}" alt="Profile">`;$('#sidebarAvatar').innerHTML=`<img src="${escapeHTML(d.avatarPath)}" alt="Profile">`;showToast('Profile picture updated.');}catch(err){showToast(err.message);}});
$('#removeAvatarButton')?.addEventListener('click',async()=>{try{await apiRequest('/api/profile/avatar',{method:'DELETE'});$('#profileAvatarPreview').src='/assets/privacyguard-guardian-shield.png';$('#topAvatar').textContent=currentUser.name.split(/\\s+/).map(x=>x[0]).join('').slice(0,2).toUpperCase();$('#sidebarAvatar').textContent='PG';showToast('Profile picture removed.');}catch(e){showToast(e.message);}});

async function initialize() {
  switchAuthTab('login');
  try {
    const result = await apiRequest('/api/auth/me');
    await enterWorkspace(result.user,result.theme,result.themeFamily);
  } catch (_) {
    $('#appShell').hidden = true;
    $('#authScreen').hidden = false;
  }
}

initialize();
