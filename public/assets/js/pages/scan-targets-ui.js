/* Modal and download flow for Nessus-compatible scan target lists. */

import { buildScanTargets, entryToLine, parseAddressFilter, scanTargetsFilename } from '../dns/scan-targets.js';
import { icon, openModal, toast } from '../ui.js';
import { downloadText, escapeHTML, formatNumber, plural } from '../utils.js';

const PREVIEW_LIMIT = 14;

const FORMAT_HINTS = {
  'hosts-ips': 'Each hostname is written on its own line, followed by its IP addresses on separate lines.',
  nessus: 'One target per line. Each hostname is paired with an address as hostname[ip], so Nessus scans the address and keeps the name as the target label.',
  hostnames: 'One hostname per line. Nessus resolves each name when the scan starts, so DNS must be reachable from the scanner.',
  addresses: 'One IP address per line. Use this for address-only coverage when DNS resolution is unreliable or out of scope.',
};

function zoneLabel(zone) {
  if (!zone?.name || zone.name === '.') return 'root zone';
  return zone.name.replace(/\.$/, '');
}

function countsFromEntries(entries) {
  const hosts = new Set();
  const ipv4 = new Set();
  const ipv6 = new Set();
  for (const entry of entries) {
    if (entry.host) hosts.add(entry.host);
    if (entry.ip) (entry.ip.includes(':') ? ipv6 : ipv4).add(entry.ip);
  }
  return { hostnames: hosts.size, ipv4: ipv4.size, ipv6: ipv6.size, lines: entries.length };
}

/**
 * Open the scan-target export dialog.
 *
 * @param {object} workspace Current workspace.
 * @param {object} model Parsed workspace model.
 * @param {object} [options]
 * @param {number[]} [options.zoneIndexes] Preselect specific zones.
 * @param {string} [options.addressFilter] Initial subnet filter.
 */
export function openScanTargetsModal(workspace, model, options = {}) {
  const zones = (model?.zones || [])
    .map((zone, index) => ({ zone, index }))
    .filter(({ zone }) => (zone.parsed?.records?.length || 0) > 0);

  if (!zones.length) {
    toast('No parsed zone records are available for a target export.', 'warn');
    return;
  }

  const requested = Array.isArray(options.zoneIndexes) ? new Set(options.zoneIndexes.map(Number)) : null;
  const initialSelection = requested
    ? new Set(zones.filter(({ index }) => requested.has(index)).map(({ index }) => index))
    : new Set(zones.map(({ index }) => index));
  const initialScope = initialSelection.size === zones.length ? 'all' : 'selected';
  const initialFilter = typeof options.addressFilter === 'string' ? options.addressFilter : '';

  const { dialog, close } = openModal({
    title: 'Export Nessus scan targets',
    lede: 'Download hostnames and IP addresses from the parsed zones as a plain target list you can upload with Nessus Upload Targets.',
    wide: true,
    body: `<div class="scan-summary">
      <div class="scan-stat"><strong data-scan-count="hostnames">0</strong><span>hostnames</span></div>
      <div class="scan-stat"><strong data-scan-count="ipv4">0</strong><span>IPv4</span></div>
      <div class="scan-stat"><strong data-scan-count="ipv6">0</strong><span>IPv6</span></div>
      <div class="scan-stat"><strong data-scan-count="lines">0</strong><span>target lines</span></div>
    </div>
    <div class="form-grid">
      <fieldset class="scan-scope span-2">
        <legend>Scope</legend>
        <label class="scan-radio"><input type="radio" name="scan-scope" value="all" ${initialScope === 'all' ? 'checked' : ''}><span><strong>All domains</strong><small>Every parsed zone in this workspace.</small></span></label>
        <label class="scan-radio"><input type="radio" name="scan-scope" value="selected" ${initialScope === 'selected' ? 'checked' : ''}><span><strong>Selected domains</strong><small>Choose one or more zones below.</small></span></label>
        <div class="scan-zone-panel" ${initialScope === 'selected' ? '' : 'hidden'}>
          <div class="scan-zone-tools"><span>Domains</span><div><button class="button-like" type="button" data-scan-select-all>Select all</button><button class="button-like" type="button" data-scan-select-none>Clear</button></div></div>
          <div class="scan-zone-list">${zones.map(({ zone, index }) => `<label class="scan-zone-option"><input type="checkbox" value="${index}" ${initialSelection.has(index) ? 'checked' : ''}><span>${escapeHTML(zoneLabel(zone))}</span><small>${plural(zone.parsed?.records?.length || 0, 'record')}${zone.view ? ` · view ${escapeHTML(zone.view)}` : ''}</small></label>`).join('')}</div>
        </div>
      </fieldset>
      <label class="field span-2"><span>Output format</span>
        <select class="select" id="scan-format">
          <option value="hosts-ips">Hostnames + IPs — separate lines</option>
          <option value="nessus">Nessus pairs — hostname[ip]</option>
          <option value="hostnames">Hostnames only</option>
          <option value="addresses">IP addresses only</option>
        </select>
        <small id="scan-format-hint">${FORMAT_HINTS['hosts-ips']}</small>
      </label>
      <label class="field span-2"><span>Only include addresses in subnet</span>
        <input id="scan-subnet" type="text" value="${escapeHTML(initialFilter)}" placeholder="192.236.0.0/16 or 192.236" autocomplete="off" spellcheck="false">
        <small id="scan-subnet-hint">Optional. Accepts CIDR, an IPv4 prefix such as 192.236, an exact IP, or comma-separated values. When set, hostnames without an in-range address are omitted.</small>
      </label>
      <label class="checkbox-field span-2"><input type="checkbox" id="scan-referenced"><span>Include referenced hostnames</span><small>Adds CNAME owners and targets from MX, NS, SRV, PTR, SVCB and HTTPS records. Off by default because some referenced names belong to third parties or sit outside the zone.</small></label>
      <label class="checkbox-field span-2"><input type="checkbox" id="scan-wildcards"><span>Include wildcard names</span><small>Wildcard owners such as *.example.com are usually poor individual scan targets. Their IP addresses are still exported.</small></label>
    </div>
    <div class="scan-preview-head"><span>Preview</span><span id="scan-preview-count"></span></div>
    <pre class="scan-preview" id="scan-preview"></pre>
    <div class="scan-liveness">
      <div class="scan-liveness-head">
        <div><strong>Reachability check</strong><span id="scan-liveness-status">Not checked</span></div>
        <div class="scan-liveness-actions">
          <button class="btn btn-sm" type="button" id="scan-check" disabled>${icon('activity', 14)} Check targets</button>
          <button class="btn btn-sm btn-ghost" type="button" id="scan-clear-check" hidden>Use all targets</button>
        </div>
      </div>
      <div class="scan-liveness-options">
        <label class="scan-check-option"><input type="checkbox" data-scan-check="http" checked disabled><span>HTTP <small>:80</small></span></label>
        <label class="scan-check-option"><input type="checkbox" data-scan-check="https" checked disabled><span>HTTPS <small>:443</small></span></label>
        <label class="scan-check-option"><input type="checkbox" data-scan-check="ftp" checked disabled><span>FTP <small>:21</small></span></label>
        <label class="scan-check-option"><input type="checkbox" data-scan-check="ping" disabled><span>Ping <small id="scan-ping-note">ICMP</small></span></label>
      </div>
      <small id="scan-liveness-hint">Optional. The local server connects directly to the targets; results filter this download only.</small>
    </div>
    <div class="callout info">${icon('info', 18)}<div><strong>Review before scanning</strong><p>Targets come only from the selected zone files. Private, internal and third-party addresses are exported exactly as written. No DNS lookups are performed unless you run the optional reachability check.</p></div></div>`,
    actions: `<button class="btn btn-ghost" type="button" data-modal-close>Cancel</button><button class="btn btn-primary" type="button" id="scan-download">${icon('download', 15)} Download targets</button>`,
  });

  const formatSelect = dialog.querySelector('#scan-format');
  const formatHint = dialog.querySelector('#scan-format-hint');
  const subnetInput = dialog.querySelector('#scan-subnet');
  const subnetHint = dialog.querySelector('#scan-subnet-hint');
  const referencedInput = dialog.querySelector('#scan-referenced');
  const wildcardInput = dialog.querySelector('#scan-wildcards');
  const scopeInputs = Array.from(dialog.querySelectorAll('input[name="scan-scope"]'));
  const zonePanel = dialog.querySelector('.scan-zone-panel');
  const zoneCheckboxes = Array.from(dialog.querySelectorAll('.scan-zone-option input[type="checkbox"]'));
  const checkInputs = Array.from(dialog.querySelectorAll('[data-scan-check]'));
  const downloadButton = dialog.querySelector('#scan-download');
  const checkButton = dialog.querySelector('#scan-check');
  const clearButton = dialog.querySelector('#scan-clear-check');
  const livenessStatus = dialog.querySelector('#scan-liveness-status');
  const livenessHint = dialog.querySelector('#scan-liveness-hint');
  const pingNote = dialog.querySelector('#scan-ping-note');
  const preview = dialog.querySelector('#scan-preview');
  const previewCount = dialog.querySelector('#scan-preview-count');
  const countNodes = {
    hostnames: dialog.querySelector('[data-scan-count="hostnames"]'),
    ipv4: dialog.querySelector('[data-scan-count="ipv4"]'),
    ipv6: dialog.querySelector('[data-scan-count="ipv6"]'),
    lines: dialog.querySelector('[data-scan-count="lines"]'),
  };
  const checkButtonLabel = checkButton.innerHTML;

  let reachabilityStatus = { enabled: false };
  let currentResult = null;
  let currentExportLines = [];
  let liveness = null;
  let checking = false;
  let checkToken = 0;
  let checkController = null;

  function currentScope() {
    return scopeInputs.find((input) => input.checked)?.value || 'all';
  }

  function currentZoneIndexes() {
    if (currentScope() === 'all') return null;
    return zoneCheckboxes.filter((input) => input.checked).map((input) => Number(input.value));
  }

  function currentOptions(addressFilters = []) {
    return {
      format: formatSelect.value,
      includeReferenced: referencedInput.checked,
      includeWildcards: wildcardInput.checked,
      zoneIndexes: currentZoneIndexes(),
      addressFilters,
    };
  }

  function currentSignature(result) {
    return result?.lines?.join('\n') || '';
  }

  function setLivenessStatus(text) {
    if (livenessStatus) livenessStatus.textContent = text;
  }

  function updateLivenessStatus() {
    if (checking) return;
    if (!liveness) {
      setLivenessStatus('Not checked');
      clearButton.hidden = true;
      return;
    }
    clearButton.hidden = false;
    if (!liveness.complete) {
      setLivenessStatus('Incomplete — using all targets');
      return;
    }
    const alive = liveness.results.filter((result) => result.alive).length;
    setLivenessStatus(`${formatNumber(alive)} / ${formatNumber(liveness.results.length)} target lines alive`);
  }

  function updateCounts(counts) {
    countNodes.hostnames.textContent = formatNumber(counts.hostnames);
    countNodes.ipv4.textContent = formatNumber(counts.ipv4);
    countNodes.ipv6.textContent = formatNumber(counts.ipv6);
    countNodes.lines.textContent = formatNumber(counts.lines);
  }

  function renderPreview() {
    if (!currentResult) {
      currentExportLines = [];
      for (const node of Object.values(countNodes)) node.textContent = '—';
      preview.textContent = 'Fix the address filter to preview targets.';
      previewCount.textContent = 'invalid filter';
      downloadButton.disabled = true;
      updateLivenessStatus();
      return;
    }
    const applyLiveness = Boolean(liveness && liveness.complete && liveness.signature === currentSignature(currentResult));
    const entries = applyLiveness
      ? currentResult.entries.filter((entry, index) => liveness.results[index]?.alive === true)
      : currentResult.entries;
    currentExportLines = entries.map(entryToLine);
    updateCounts(applyLiveness ? countsFromEntries(entries) : currentResult.counts);
    const visible = currentExportLines.slice(0, PREVIEW_LIMIT);
    preview.textContent = visible.length
      ? visible.join('\n')
      : applyLiveness ? 'No alive targets answered.' : 'No targets match the current options.';
    if (applyLiveness) {
      previewCount.textContent = `${formatNumber(currentExportLines.length)} alive of ${formatNumber(currentResult.lines.length)} target lines${currentExportLines.length > visible.length ? ` · showing first ${visible.length}` : ''}`;
    } else {
      previewCount.textContent = currentExportLines.length
        ? `${plural(currentExportLines.length, 'line')}${currentExportLines.length > visible.length ? ` · showing first ${visible.length}` : ''}`
        : 'nothing to export';
    }
    downloadButton.disabled = checking || currentExportLines.length === 0;
    updateLivenessStatus();
  }

  function refresh() {
    formatHint.textContent = FORMAT_HINTS[formatSelect.value] || FORMAT_HINTS['hosts-ips'];
    const filter = parseAddressFilter(subnetInput.value);
    subnetHint.classList.toggle('text-danger', Boolean(filter.error));
    if (filter.error) {
      subnetHint.textContent = filter.error;
      currentResult = null;
      liveness = null;
      checkButton.disabled = true;
      renderPreview();
      return;
    }
    const result = buildScanTargets(model, currentOptions(filter.filters));
    if (liveness && liveness.signature !== currentSignature(result)) liveness = null;
    currentResult = result;
    checkButton.disabled = checking || !reachabilityStatus.enabled || !currentResult.entries.length;
    if (filter.filters.length) {
      const excluded = result.skipped.addressFiltered;
      subnetHint.textContent = `Only addresses inside ${filter.filters.map((item) => item.label).join(', ')} are exported.${excluded ? ` ${plural(excluded, 'address record')} excluded.` : ''}`;
    } else {
      subnetHint.textContent = 'Optional. Accepts CIDR, an IPv4 prefix such as 192.236, an exact IP, or comma-separated values. When set, hostnames without an in-range address are omitted.';
    }
    renderPreview();
  }

  function setBusy(busy) {
    for (const input of [formatSelect, subnetInput, referencedInput, wildcardInput, ...scopeInputs, ...zoneCheckboxes]) {
      input.disabled = busy;
    }
    for (const input of checkInputs) {
      input.disabled = busy || !reachabilityStatus.enabled || (input.dataset.scanCheck === 'ping' && !reachabilityStatus.ping);
    }
    for (const button of [dialog.querySelector('[data-scan-select-all]'), dialog.querySelector('[data-scan-select-none]')]) {
      if (button) button.disabled = busy;
    }
    checkButton.disabled = busy || !reachabilityStatus.enabled;
    clearButton.disabled = busy;
    downloadButton.disabled = busy || currentExportLines.length === 0;
  }

  async function loadReachabilityStatus() {
    try {
      const response = await fetch('/api/reachability-status', { cache: 'no-store', credentials: 'same-origin' });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.error || `HTTP ${response.status}`);
      if (!document.body.contains(dialog)) return;
      reachabilityStatus = data;
      if (!data.enabled) {
        livenessHint.classList.remove('text-warn');
        livenessHint.textContent = 'Server-side checks are disabled. Set BIND_WORKBENCH_REACHABILITY=1 and restart the server.';
        setBusy(false);
        refresh();
        return;
      }
      if (pingNote) pingNote.textContent = data.ping ? 'ICMP' : 'ICMP · unavailable';
      const hint = [];
      if (!data.appAuth) hint.push('Warning: no app password is set; anyone who can reach this page can run network checks.');
      hint.push(data.ping
        ? 'Optional. The local server connects directly to these targets. A target is kept only if it answers at least one selected check.'
        : 'Optional. The local server checks HTTP, HTTPS and FTP. A target is kept only if it answers at least one selected check. ICMP ping is unavailable in this server.');
      if (!data.allowLocal) hint.push('Loopback, link-local and cloud metadata targets are blocked; set BIND_WORKBENCH_REACHABILITY_ALLOW_LOCAL=1 to allow them.');
      if (!data.allowLocal && !data.allowPrivate) hint.push('Private and non-global addresses are also blocked; set BIND_WORKBENCH_REACHABILITY_ALLOW_PRIVATE=1 to allow them.');
      livenessHint.classList.toggle('text-warn', !data.appAuth);
      livenessHint.textContent = hint.join(' ');
      setBusy(false);
      refresh();
    } catch {
      if (!document.body.contains(dialog)) return;
      livenessHint.classList.remove('text-warn');
      livenessHint.textContent = 'Reachability service is unavailable. The target export still works without it.';
      checkButton.disabled = true;
    }
  }

  async function runCheck() {
    if (checking || !reachabilityStatus.enabled || !currentResult?.entries?.length) return;
    const checks = checkInputs
      .filter((input) => input.checked && !input.disabled)
      .map((input) => input.dataset.scanCheck);
    if (!checks.length) {
      toast('Select at least one reachability check.', 'warn');
      return;
    }
    const result = currentResult;
    const signature = currentSignature(result);
    checkToken += 1;
    const token = checkToken;
    const controller = typeof AbortController === 'function' ? new AbortController() : null;
    checkController = controller;
    liveness = null;
    checking = true;
    setBusy(true);
    checkButton.innerHTML = '<span class="spinner"></span> Checking…';
    setLivenessStatus(`Checking ${plural(result.entries.length, 'target')}…`);
    const results = [];
    let complete = true;
    try {
      const batchSize = Math.max(1, Math.min(40, Number(reachabilityStatus.maxTargets) || 40));
      for (let offset = 0; offset < result.entries.length; offset += batchSize) {
        if (token !== checkToken) return;
        const batch = result.entries.slice(offset, offset + batchSize);
        setLivenessStatus(`Checking ${offset + 1}–${offset + batch.length} of ${result.entries.length}…`);
        const response = await fetch('/api/reachability', {
          method: 'POST',
          credentials: 'same-origin',
          cache: 'no-store',
          signal: controller?.signal,
          headers: {
            'Content-Type': 'application/json',
            'X-Bind-Reachability': '1',
          },
          body: JSON.stringify({ checks, targets: batch }),
        });
        const data = await response.json().catch(() => ({}));
        if (!response.ok || !data.ok) throw new Error(data.error || `Reachability check failed (HTTP ${response.status}).`);
        if (!Array.isArray(data.results) || data.results.length !== batch.length) {
          throw new Error('The server returned an incomplete result.');
        }
        results.push(...data.results);
        if (data.complete === false) complete = false;
      }
      if (token !== checkToken || !document.body.contains(dialog)) return;
      if (results.length !== result.entries.length) {
        throw new Error('The server returned an incomplete result.');
      }
      liveness = { signature, results, complete };
      const alive = results.filter((item) => item.alive).length;
      if (complete) {
        toast(`${formatNumber(alive)} of ${formatNumber(results.length)} target lines answered.`, alive ? 'ok' : 'warn');
      } else {
        toast('The check hit its time limit. All targets are still included; run again with fewer targets.', 'warn');
      }
    } catch (error) {
      if (token !== checkToken || error?.name === 'AbortError') return;
      toast(error?.message || 'The reachability check failed.', 'danger');
      setLivenessStatus('Check failed');
    } finally {
      if (token === checkToken) {
        checking = false;
        checkController = null;
        checkButton.innerHTML = checkButtonLabel;
        setBusy(false);
        refresh();
      }
    }
  }

  scopeInputs.forEach((input) => {
    input.addEventListener('change', () => {
      zonePanel.hidden = currentScope() !== 'selected';
      refresh();
    });
  });
  zoneCheckboxes.forEach((input) => input.addEventListener('change', refresh));
  dialog.querySelector('[data-scan-select-all]')?.addEventListener('click', () => {
    zoneCheckboxes.forEach((input) => { input.checked = true; });
    refresh();
  });
  dialog.querySelector('[data-scan-select-none]')?.addEventListener('click', () => {
    zoneCheckboxes.forEach((input) => { input.checked = false; });
    refresh();
  });
  formatSelect.addEventListener('change', refresh);
  subnetInput.addEventListener('input', refresh);
  referencedInput.addEventListener('change', refresh);
  wildcardInput.addEventListener('change', refresh);
  checkInputs.forEach((input) => {
    input.addEventListener('change', () => {
      if (!liveness) return;
      liveness = null;
      refresh();
    });
  });
  checkButton.addEventListener('click', runCheck);
  clearButton.addEventListener('click', () => {
    liveness = null;
    refresh();
  });
  dialog.addEventListener('close', () => {
    checkToken += 1;
    checkController?.abort();
  });

  downloadButton.addEventListener('click', () => {
    if (!currentExportLines.length) {
      toast('No targets to export.', 'warn');
      return;
    }
    downloadText(scanTargetsFilename(workspace), `${currentExportLines.join('\n')}\n`);
    toast(`Downloaded ${plural(currentExportLines.length, 'target line')}.`, 'ok');
    close();
  });

  void loadReachabilityStatus();
  refresh();
}
