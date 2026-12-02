/* Modal and download flow for Nessus-compatible scan target lists. */

import { buildScanTargets, parseAddressFilter, scanTargetsFilename } from '../dns/scan-targets.js';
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

/**
 * Open the scan-target export dialog.
 *
 * @param {object} workspace Current workspace.
 * @param {object} model Parsed workspace model.
 * @param {object} [options]
 * @param {number[]} [options.zoneIndexes] Preselect specific zones.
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
    <div class="callout info">${icon('info', 18)}<div><strong>Review before scanning</strong><p>Targets come only from the selected zone files. Private, internal and third-party addresses are exported exactly as written. No DNS lookups are performed here, so a hostname without an A/AAAA record is left for Nessus to resolve.</p></div></div>`,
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
  const downloadButton = dialog.querySelector('#scan-download');
  const preview = dialog.querySelector('#scan-preview');
  const previewCount = dialog.querySelector('#scan-preview-count');
  const countNodes = {
    hostnames: dialog.querySelector('[data-scan-count="hostnames"]'),
    ipv4: dialog.querySelector('[data-scan-count="ipv4"]'),
    ipv6: dialog.querySelector('[data-scan-count="ipv6"]'),
    lines: dialog.querySelector('[data-scan-count="lines"]'),
  };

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

  function refresh() {
    formatHint.textContent = FORMAT_HINTS[formatSelect.value] || FORMAT_HINTS['hosts-ips'];
    const filter = parseAddressFilter(subnetInput.value);
    subnetHint.classList.toggle('text-danger', Boolean(filter.error));
    if (filter.error) {
      subnetHint.textContent = filter.error;
      for (const node of Object.values(countNodes)) node.textContent = '—';
      preview.textContent = 'Fix the address filter to preview targets.';
      previewCount.textContent = 'invalid filter';
      downloadButton.disabled = true;
      return;
    }
    const result = buildScanTargets(model, currentOptions(filter.filters));
    countNodes.hostnames.textContent = formatNumber(result.counts.hostnames);
    countNodes.ipv4.textContent = formatNumber(result.counts.ipv4);
    countNodes.ipv6.textContent = formatNumber(result.counts.ipv6);
    countNodes.lines.textContent = formatNumber(result.counts.lines);
    const visible = result.lines.slice(0, PREVIEW_LIMIT);
    preview.textContent = visible.length ? visible.join('\n') : 'No targets match the current options.';
    previewCount.textContent = result.lines.length
      ? `${plural(result.lines.length, 'line')}${result.lines.length > visible.length ? ` · showing first ${visible.length}` : ''}`
      : 'nothing to export';
    downloadButton.disabled = result.lines.length === 0;
    if (filter.filters.length) {
      const excluded = result.skipped.addressFiltered;
      subnetHint.textContent = `Only addresses inside ${filter.filters.map((item) => item.label).join(', ')} are exported.${excluded ? ` ${plural(excluded, 'address record')} excluded.` : ''}`;
    } else {
      subnetHint.textContent = 'Optional. Accepts CIDR, an IPv4 prefix such as 192.236, an exact IP, or comma-separated values. When set, hostnames without an in-range address are omitted.';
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

  downloadButton.addEventListener('click', () => {
    const filter = parseAddressFilter(subnetInput.value);
    if (filter.error) {
      toast(filter.error, 'danger');
      subnetInput.focus();
      return;
    }
    const result = buildScanTargets(model, currentOptions(filter.filters));
    if (!result.lines.length) {
      toast('No scan targets match the current scope.', 'warn');
      return;
    }
    downloadText(scanTargetsFilename(workspace), result.text);
    toast(`Downloaded ${plural(result.lines.length, 'Nessus target')}.`, 'ok');
    close();
  });

  refresh();
}
