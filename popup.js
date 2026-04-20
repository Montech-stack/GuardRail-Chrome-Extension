/* popup.js — GuardRail Chrome Extension */

const $ = id => document.getElementById(id);

let currentFindings = [];

async function getCurrentTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab;
}

function show(...ids) {
  ['idleState','loadingState','resultsState','cleanState'].forEach(id => {
    $(id).classList.toggle('hidden', !ids.includes(id));
  });
}

function renderBadge(label, count, cls) {
  if (!count) return '';
  return `<span class="badge ${cls}">${count} ${label}</span>`;
}

function severityOrder(s) {
  return { critical: 0, high: 1, medium: 2, low: 3 }[s] ?? 4;
}

function renderFindings(findings) {
  const sorted = [...findings].sort((a, b) => severityOrder(a.severity) - severityOrder(b.severity));

  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  sorted.forEach(f => { if (counts[f.severity] !== undefined) counts[f.severity]++; });

  $('summaryBar').innerHTML =
    renderBadge('Critical', counts.critical, 'badge-critical') +
    renderBadge('High',     counts.high,     'badge-high')     +
    renderBadge('Medium',   counts.medium,   'badge-medium')   +
    renderBadge('Low',      counts.low,      'badge-low');

  $('findingsList').innerHTML = sorted.map((f, i) => `
    <div class="finding" data-index="${i}">
      <div class="finding-header">
        <div class="severity-dot dot-${f.severity}"></div>
        <div class="finding-title">${escHtml(f.title)}</div>
      </div>
      <div class="finding-body" id="fb-${i}">
        <div class="finding-desc">${escHtml(f.description)}</div>
        ${f.fix ? `<div class="finding-fix">${escHtml(f.fix)}</div>` : ''}
      </div>
    </div>
  `).join('');

  // Toggle expand on click
  document.querySelectorAll('.finding').forEach(el => {
    el.addEventListener('click', () => {
      const body = document.getElementById(`fb-${el.dataset.index}`);
      body.classList.toggle('open');
    });
  });
}

function escHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

async function runScan() {
  const tab = await getCurrentTab();

  // Show URL
  $('urlBar').textContent = tab.url ?? '—';

  // Guard: can't scan chrome:// or extension pages
  if (!tab.url || tab.url.startsWith('chrome') || tab.url.startsWith('about')) {
    $('urlBar').textContent = tab.url ?? '—';
    show('idleState');
    $('idleState').querySelector('p').textContent = 'Cannot scan this page type.';
    return;
  }

  show('loadingState');
  $('scanBtn').disabled = true;
  $('rescanBtn').classList.add('hidden');

  try {
    const [{ result: findings }] = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      files: ['scanner.js'],
    });

    currentFindings = findings ?? [];

    if (currentFindings.length === 0) {
      show('cleanState');
    } else {
      renderFindings(currentFindings);
      show('resultsState');
    }
  } catch (err) {
    show('idleState');
    $('idleState').querySelector('p').textContent = 'Scan failed: ' + err.message;
  } finally {
    $('scanBtn').disabled = false;
    $('scanBtn').classList.add('hidden');
    $('rescanBtn').classList.remove('hidden');
  }
}

document.addEventListener('DOMContentLoaded', async () => {
  const tab = await getCurrentTab();
  $('urlBar').textContent = tab?.url ?? '—';

  $('scanBtn').addEventListener('click', runScan);
  $('rescanBtn').addEventListener('click', () => {
    $('scanBtn').classList.remove('hidden');
    $('rescanBtn').classList.add('hidden');
    show('idleState');
    $('idleState').querySelector('p').textContent = 'Click Scan to audit this page';
    currentFindings = [];
    runScan();
  });
});
