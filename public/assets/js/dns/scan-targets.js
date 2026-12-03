/* Build vulnerability-scanner target lists from parsed zone records. */

import { formatIPv6, isWildcard, parseIPv6, stripTrailingDot } from './names.js';

/*
 * Nessus accepts one target per line. Plain hostnames and plain IP addresses
 * work directly. The hostname[ip] form scans the address inside the brackets
 * while keeping the hostname as the target label.
 */
const REFERENCED_NAME_FIELDS = new Map([
  ['CNAME', 'target'],
  ['NS', 'target'],
  ['PTR', 'target'],
  ['MX', 'exchange'],
  ['SRV', 'target'],
  ['SVCB', 'target'],
  ['HTTPS', 'target'],
  ['NAPTR', 'replacement'],
  ['AFSDB', 'target'],
  ['KX', 'target'],
  ['RT', 'target'],
]);

const FORMATS = new Set(['hosts-ips', 'nessus', 'hostnames', 'addresses']);

function cleanHostname(value) {
  const name = stripTrailingDot(String(value ?? '').trim()).toLowerCase();
  if (!name || name === '.') return null;
  /* Keep the generated target list unambiguous for scanner parsers. */
  if (/[\s\[\],;/"#\\]/.test(name)) return null;
  return name;
}

function isIPv6(address) {
  return String(address).includes(':');
}

function compareAddresses(left, right) {
  const leftFamily = isIPv6(left) ? 6 : 4;
  const rightFamily = isIPv6(right) ? 6 : 4;
  if (leftFamily !== rightFamily) return leftFamily - rightFamily;
  if (leftFamily === 4) {
    const leftParts = left.split('.').map(Number);
    const rightParts = right.split('.').map(Number);
    for (let index = 0; index < 4; index += 1) {
      if (leftParts[index] !== rightParts[index]) return leftParts[index] - rightParts[index];
    }
    return 0;
  }
  return left.localeCompare(right);
}

function compareHostnames(left, right) {
  return left.localeCompare(right);
}

function ipv4ToInt(value) {
  const parts = String(value ?? '').trim().split('.').map(Number);
  if (parts.length !== 4 || parts.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) return null;
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

function intToIPv4(value) {
  return [value >>> 24, (value >>> 16) & 255, (value >>> 8) & 255, value & 255].join('.');
}

function ipv6ToBigInt(value) {
  const groups = parseIPv6(value);
  if (!groups) return null;
  let result = 0n;
  for (const group of groups) result = (result << 16n) | BigInt(group);
  return result;
}

function bigIntToIPv6(value) {
  const groups = [];
  let remaining = value;
  for (let index = 7; index >= 0; index -= 1) {
    groups[index] = Number(remaining & 0xffffn);
    remaining >>= 16n;
  }
  return formatIPv6(groups);
}

function ipv4Filter(octets, bits) {
  const value = ((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0;
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  const network = (value & mask) >>> 0;
  return { family: 4, bits, value: network, mask, label: `${intToIPv4(network)}/${bits}` };
}

function ipv6Filter(groups, bits) {
  let value = 0n;
  for (const group of groups) value = (value << 16n) | BigInt(group);
  const hostBits = 128n - BigInt(bits);
  const mask = bits === 0 ? 0n : ((1n << 128n) - 1n) ^ ((1n << hostBits) - 1n);
  const network = value & mask;
  return { family: 6, bits, value: network, mask, label: `${bigIntToIPv6(network)}/${bits}` };
}

function parseIPv4Prefix(value) {
  const trimmed = String(value ?? '').replace(/\.+$/, '');
  if (!trimmed) return null;
  const parts = trimmed.split('.');
  if (parts.length > 4) return null;
  const octets = [0, 0, 0, 0];
  let prefixParts = parts.length;
  for (let index = 0; index < parts.length; index += 1) {
    const part = parts[index];
    if (part === '*') {
      for (let rest = index; rest < parts.length; rest += 1) {
        if (parts[rest] !== '*') return null;
      }
      prefixParts = index;
      break;
    }
    if (!/^\d{1,3}$/.test(part)) return null;
    const number = Number(part);
    if (number > 255) return null;
    octets[index] = number;
  }
  return { octets, bits: Math.min(32, prefixParts * 8) };
}

function parseFilterToken(token) {
  const slash = token.lastIndexOf('/');
  let addressPart = token;
  let bitsText = null;
  if (slash >= 0) {
    addressPart = token.slice(0, slash);
    bitsText = token.slice(slash + 1);
    if (!/^\d{1,3}$/.test(bitsText)) throw new Error(`Invalid prefix length in “${token}”.`);
  }
  if (addressPart.includes(':')) {
    const groups = parseIPv6(addressPart);
    if (!groups) throw new Error(`Invalid IPv6 address in “${token}”.`);
    const bits = bitsText === null ? 128 : Number(bitsText);
    if (bits > 128) throw new Error(`IPv6 prefix length in “${token}” must be 0–128.`);
    return ipv6Filter(groups, bits);
  }
  const parsed = parseIPv4Prefix(addressPart);
  if (!parsed) throw new Error(`Invalid IPv4 address or prefix in “${token}”.`);
  const bits = bitsText === null ? parsed.bits : Number(bitsText);
  if (bits > 32) throw new Error(`IPv4 prefix length in “${token}” must be 0–32.`);
  return ipv4Filter(parsed.octets, bits);
}

/**
 * Parse a user-entered subnet filter. Empty input means no filter.
 * Accepts CIDR, IPv4 prefixes such as 192.236 or 192.236., exact IPs,
 * trailing wildcards such as 192.236.*, and comma/space-separated entries.
 */
export function parseAddressFilter(value) {
  const text = String(value ?? '').trim();
  if (!text) return { filters: [], error: null };
  const filters = [];
  for (const token of text.split(/[\s,;]+/).filter(Boolean)) {
    try {
      filters.push(parseFilterToken(token));
    } catch (error) {
      return {
        filters: [],
        error: `${error.message} Use CIDR (192.236.0.0/16), an IPv4 prefix (192.236), an exact IP, or comma-separated values.`,
      };
    }
  }
  return { filters, error: null };
}

export function addressMatchesFilters(address, filters = []) {
  if (!filters.length) return true;
  const text = String(address ?? '').trim();
  if (!text) return false;
  if (text.includes(':')) {
    const value = ipv6ToBigInt(text);
    if (value === null) return false;
    return filters.some((filter) => filter.family === 6 && (value & filter.mask) === filter.value);
  }
  const value = ipv4ToInt(text);
  if (value === null) return false;
  return filters.some((filter) => filter.family === 4 && ((value & filter.mask) >>> 0) === filter.value);
}

function selectedZoneIndexes(options) {
  if (!Array.isArray(options?.zoneIndexes)) return null;
  return new Set(
    options.zoneIndexes
      .map((value) => Number(value))
      .filter((value) => Number.isInteger(value) && value >= 0),
  );
}

/**
 * Collect hostnames and addresses from the parsed zones.
 *
 * @param {object} model Parsed workspace model.
 * @param {object} [options]
 * @param {boolean} [options.includeReferenced] Include CNAME owners and
 *   MX/NS/SRV/PTR/SVCB/HTTPS/NAPTR/etc. target names.
 * @param {boolean} [options.includeWildcards] Include wildcard owner names.
 * @param {boolean} [options.includeOutOfZone] Include records outside the
 *   zone origin. Off by default because BIND will not serve them.
 * @param {object[]} [options.addressFilters] Parsed filters from
 *   parseAddressFilter(). Only addresses inside at least one filter are kept.
 * @param {number[]} [options.zoneIndexes] Limit the export to these zone
 *   indexes. Omit or pass null for every zone.
 */
export function collectScanTargets(model, options = {}) {
  const includeReferenced = options.includeReferenced === true;
  const includeWildcards = options.includeWildcards === true;
  const includeOutOfZone = options.includeOutOfZone === true;
  const addressFilters = Array.isArray(options.addressFilters) ? options.addressFilters : [];
  const zoneIndexes = selectedZoneIndexes(options);
  const hostAddresses = new Map();
  const addresses = new Set();
  const referencedHostnames = new Set();
  const skipped = { wildcards: 0, outOfZone: 0, nonIN: 0, invalidAddresses: 0, addressFiltered: 0 };
  let zones = 0;

  function addHost(hostname, address = null) {
    if (!hostAddresses.has(hostname)) hostAddresses.set(hostname, new Set());
    if (address) {
      hostAddresses.get(hostname).add(address);
      addresses.add(address);
    }
  }

  for (const [index, zone] of (model?.zones || []).entries()) {
    if (zoneIndexes && !zoneIndexes.has(index)) continue;
    zones += 1;
    for (const record of zone.parsed?.records || []) {
      if (record.class && record.class !== 'IN') {
        skipped.nonIN += 1;
        continue;
      }
      if (!includeOutOfZone && record.inZone === false) {
        skipped.outOfZone += 1;
        continue;
      }
      if (record.type === 'A' || record.type === 'AAAA') {
        const address = record.data?.address;
        if (!address) {
          skipped.invalidAddresses += 1;
          continue;
        }
        if (addressFilters.length && !addressMatchesFilters(address, addressFilters)) {
          skipped.addressFiltered += 1;
          continue;
        }
        const hostname = cleanHostname(record.owner);
        if (!hostname) {
          addresses.add(address);
          continue;
        }
        if (isWildcard(hostname) && !includeWildcards) {
          skipped.wildcards += 1;
          /* The address is still useful even when the wildcard name is not. */
          addresses.add(address);
          continue;
        }
        addHost(hostname, address);
        continue;
      }
      if (!includeReferenced) continue;
      if (record.type === 'CNAME') {
        const owner = cleanHostname(record.owner);
        if (owner && (includeWildcards || !isWildcard(owner))) referencedHostnames.add(owner);
      }
      const field = REFERENCED_NAME_FIELDS.get(record.type);
      if (!field) continue;
      const target = cleanHostname(record.data?.[field]);
      if (!target) continue;
      if (isWildcard(target) && !includeWildcards) {
        skipped.wildcards += 1;
        continue;
      }
      referencedHostnames.add(target);
    }
  }

  /*
   * A hostname without an address cannot be checked against the subnet
   * filter, so referenced names are only added when no filter is active.
   * Referenced names that also have an allowed A/AAAA record are already in
   * the map and stay there.
   */
  if (!addressFilters.length) {
    for (const hostname of referencedHostnames) addHost(hostname);
  }

  const hostnames = Array.from(hostAddresses.keys()).sort(compareHostnames);
  const pairs = [];
  for (const hostname of hostnames) {
    const hostAddressList = Array.from(hostAddresses.get(hostname)).sort(compareAddresses);
    for (const address of hostAddressList) pairs.push({ hostname, address });
  }
  const ipv4 = Array.from(addresses).filter((address) => !isIPv6(address)).sort(compareAddresses);
  const ipv6 = Array.from(addresses).filter(isIPv6).sort(compareAddresses);
  const pairedAddresses = new Set(pairs.map((pair) => pair.address));

  return {
    zones,
    hostnames,
    pairs,
    ipv4,
    ipv6,
    addresses: [...ipv4, ...ipv6],
    standaloneAddresses: [...ipv4, ...ipv6].filter((address) => !pairedAddresses.has(address)),
    hostnamesWithoutAddresses: hostnames.filter((hostname) => hostAddresses.get(hostname).size === 0),
    skipped,
  };
}

export function entryToLine(entry) {
  if (entry.kind === 'pair') return `${entry.host}[${entry.ip}]`;
  if (entry.kind === 'ip') return entry.ip;
  return entry.host;
}

export function targetEntries(collected, options = {}) {
  const format = FORMATS.has(options.format) ? options.format : 'hosts-ips';
  if (format === 'hostnames') return collected.hostnames.map((host) => ({ kind: 'hostname', host }));
  if (format === 'addresses') return collected.addresses.map((ip) => ({ kind: 'ip', ip }));
  if (format === 'nessus') {
    const entries = collected.pairs.map((pair) => ({ kind: 'pair', host: pair.hostname, ip: pair.address }));
    for (const host of collected.hostnamesWithoutAddresses) entries.push({ kind: 'hostname', host });
    for (const ip of collected.standaloneAddresses) entries.push({ kind: 'ip', ip });
    return entries;
  }
  const addressesByHostname = new Map();
  for (const pair of collected.pairs) {
    if (!addressesByHostname.has(pair.hostname)) addressesByHostname.set(pair.hostname, []);
    addressesByHostname.get(pair.hostname).push(pair.address);
  }
  const entries = [];
  for (const hostname of collected.hostnames) {
    entries.push({ kind: 'hostname', host: hostname });
    for (const address of addressesByHostname.get(hostname) || []) entries.push({ kind: 'ip', ip: address });
  }
  for (const address of collected.standaloneAddresses) entries.push({ kind: 'ip', ip: address });
  return entries;
}

function targetLines(entries) {
  return entries.map(entryToLine);
}

/**
 * Build the downloadable target list.
 *
 * @returns {{text: string, lines: string[], counts: object, skipped: object, collected: object}}
 */
export function buildScanTargets(model, options = {}) {
  const collected = collectScanTargets(model, options);
  const entries = targetEntries(collected, options);
  const lines = targetLines(entries);
  return {
    text: lines.length ? `${lines.join('\n')}\n` : '',
    lines,
    entries,
    counts: {
      zones: collected.zones,
      hostnames: collected.hostnames.length,
      ipv4: collected.ipv4.length,
      ipv6: collected.ipv6.length,
      addresses: collected.addresses.length,
      pairs: collected.pairs.length,
      lines: lines.length,
    },
    skipped: collected.skipped,
    collected,
  };
}

export function scanTargetsFilename(workspace) {
  const slug = String(workspace?.name || 'bind-workspace')
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '');
  return `${slug || 'bind-workspace'}-nessus-targets.txt`;
}
