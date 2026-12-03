import test from 'node:test';
import assert from 'node:assert/strict';
import { addressMatchesFilters, buildScanTargets, collectScanTargets, parseAddressFilter, scanTargetsFilename } from '../public/assets/js/dns/scan-targets.js';
import { createWorkspace, parseWorkspace } from '../public/assets/js/dns/workspace.js';

const workspace = createWorkspace('Example targets', [
  {
    path: 'db.example.com',
    content: `$ORIGIN example.com.
$TTL 300
@ IN SOA ns1.example.com. hostmaster.example.com. ( 1 3600 900 1209600 300 )
@ IN NS ns1.example.com.
@ IN MX 10 mail.example.net.
ns1 IN A 192.0.2.53
www IN A 192.0.2.80
www IN AAAA 2001:db8::80
mail IN A 192.0.2.25
alias IN CNAME www
*.wild IN A 192.0.2.99
outside.example.net. IN A 203.0.113.5
`,
  },
  {
    path: 'db.other.test',
    content: `$ORIGIN other.test.
$TTL 300
@ IN SOA ns1.other.test. hostmaster.other.test. ( 1 3600 900 1209600 300 )
@ IN NS ns1.other.test.
ns1 IN A 198.51.100.53
api IN A 198.51.100.10
api IN AAAA 2001:db8::10
`,
  },
]);
const model = parseWorkspace(workspace);

const subnetModel = parseWorkspace(createWorkspace('Subnet targets', [
  {
    path: 'db.corp.example',
    content: `$ORIGIN corp.example.
$TTL 300
@ IN SOA ns1.corp.example. hostmaster.corp.example. ( 1 3600 900 1209600 300 )
@ IN NS ns1.corp.example.
ns1 IN A 192.236.0.53
intra IN A 192.236.10.20
intra IN A 192.236.11.20
mixed IN A 192.236.12.10
mixed IN A 203.0.113.10
external IN A 203.0.113.20
v6 IN AAAA 2001:db8::20
alias IN CNAME intra
`,
  },
]));

test('collects A and AAAA owners and addresses, skipping wildcards by default', () => {
  const collected = collectScanTargets(model);
  assert.deepEqual(collected.hostnames, [
    'api.other.test',
    'mail.example.com',
    'ns1.example.com',
    'ns1.other.test',
    'www.example.com',
  ]);
  assert.ok(collected.addresses.includes('192.0.2.80'));
  assert.ok(collected.addresses.includes('2001:db8::80'));
  assert.ok(collected.addresses.includes('192.0.2.99'));
  assert.equal(collected.skipped.wildcards, 1);
  assert.equal(collected.skipped.outOfZone, 1);
  assert.ok(!collected.hostnames.some((hostname) => hostname.startsWith('*.')));
  assert.ok(!collected.hostnames.includes('outside.example.net'));
});

test('writes hostnames and their IP addresses on separate lines by default', () => {
  const result = buildScanTargets(model);
  assert.deepEqual(result.lines, [
    'api.other.test',
    '198.51.100.10',
    '2001:db8::10',
    'mail.example.com',
    '192.0.2.25',
    'ns1.example.com',
    '192.0.2.53',
    'ns1.other.test',
    '198.51.100.53',
    'www.example.com',
    '192.0.2.80',
    '2001:db8::80',
    '192.0.2.99',
  ]);
  assert.ok(!result.lines.some((line) => line.includes('*.wild')));
  assert.ok(!result.lines.includes('alias.example.com'));
  assert.ok(result.text.endsWith('\n'));
  assert.equal(result.counts.lines, result.lines.length);
});

test('exposes structured target entries for reachability checks', () => {
  const result = buildScanTargets(model);
  assert.deepEqual(result.entries.slice(0, 3), [
    { kind: 'hostname', host: 'api.other.test' },
    { kind: 'ip', ip: '198.51.100.10' },
    { kind: 'ip', ip: '2001:db8::10' },
  ]);
  const pairs = buildScanTargets(model, { format: 'nessus' });
  assert.deepEqual(pairs.entries[0], { kind: 'pair', host: 'api.other.test', ip: '198.51.100.10' });
});

test('builds a Nessus target list with hostname[ip] pairs when requested', () => {
  const result = buildScanTargets(model, { format: 'nessus' });
  assert.ok(result.lines.includes('www.example.com[192.0.2.80]'));
  assert.ok(result.lines.includes('www.example.com[2001:db8::80]'));
  assert.ok(result.lines.includes('api.other.test[198.51.100.10]'));
  assert.ok(result.lines.includes('192.0.2.99'));
  assert.ok(!result.lines.some((line) => line.includes('*.wild')));
  assert.ok(!result.lines.some((line) => line.includes('alias.example.com')));
});

test('can limit the export to selected zones', () => {
  const result = buildScanTargets(model, { zoneIndexes: [1] });
  assert.equal(result.counts.zones, 1);
  assert.deepEqual(result.collected.hostnames, ['api.other.test', 'ns1.other.test']);
  assert.ok(!result.lines.some((line) => line.includes('192.0.2.80')));
  assert.deepEqual(result.lines, [
    'api.other.test',
    '198.51.100.10',
    '2001:db8::10',
    'ns1.other.test',
    '198.51.100.53',
  ]);
});

test('can include referenced hostnames from CNAME and MX records', () => {
  const result = buildScanTargets(model, { includeReferenced: true });
  assert.ok(result.lines.includes('alias.example.com'));
  assert.ok(result.lines.includes('mail.example.net'));
  assert.ok(result.lines.includes('www.example.com'));
  assert.ok(result.lines.includes('192.0.2.80'));
});

test('supports hostnames-only and addresses-only formats', () => {
  const hostnames = buildScanTargets(model, { format: 'hostnames' });
  assert.ok(hostnames.lines.includes('www.example.com'));
  assert.ok(!hostnames.lines.some((line) => line.includes('192.0.2.')));

  const addresses = buildScanTargets(model, { format: 'addresses' });
  assert.deepEqual(addresses.lines, [
    '192.0.2.25',
    '192.0.2.53',
    '192.0.2.80',
    '192.0.2.99',
    '198.51.100.10',
    '198.51.100.53',
    '2001:db8::10',
    '2001:db8::80',
  ]);
  assert.ok(!addresses.lines.some((line) => line.includes('[')));
});

test('can include wildcard names and out-of-zone records on request', () => {
  const result = buildScanTargets(model, { includeWildcards: true, includeOutOfZone: true });
  assert.ok(result.lines.includes('*.wild.example.com'));
  assert.ok(result.lines.includes('192.0.2.99'));
  assert.ok(result.lines.includes('outside.example.net'));
  assert.ok(result.lines.includes('203.0.113.5'));
  assert.equal(result.counts.lines, result.lines.length);
});

test('parses subnet prefixes, CIDR blocks and exact IPs', () => {
  const prefix = parseAddressFilter('192.236');
  assert.equal(prefix.error, null);
  assert.equal(prefix.filters.length, 1);
  assert.equal(prefix.filters[0].label, '192.236.0.0/16');
  assert.ok(addressMatchesFilters('192.236.10.20', prefix.filters));
  assert.ok(!addressMatchesFilters('192.237.10.20', prefix.filters));

  const cidr = parseAddressFilter('192.236.10.0/24');
  assert.ok(addressMatchesFilters('192.236.10.255', cidr.filters));
  assert.ok(!addressMatchesFilters('192.236.11.1', cidr.filters));

  const exact = parseAddressFilter('192.236.10.20');
  assert.ok(addressMatchesFilters('192.236.10.20', exact.filters));
  assert.ok(!addressMatchesFilters('192.236.10.21', exact.filters));

  const ipv6 = parseAddressFilter('2001:db8::/32');
  assert.ok(addressMatchesFilters('2001:db8::20', ipv6.filters));
  assert.ok(!addressMatchesFilters('2001:db9::20', ipv6.filters));

  const invalid = parseAddressFilter('192.236.999');
  assert.ok(invalid.error);
  assert.equal(invalid.filters.length, 0);
});

test('filters exports to addresses inside the configured subnet', () => {
  const filter = parseAddressFilter('192.236');
  const result = buildScanTargets(subnetModel, { addressFilters: filter.filters });
  assert.deepEqual(result.lines, [
    'intra.corp.example',
    '192.236.10.20',
    '192.236.11.20',
    'mixed.corp.example',
    '192.236.12.10',
    'ns1.corp.example',
    '192.236.0.53',
  ]);
  assert.ok(!result.lines.some((line) => line.includes('203.0.113')));
  assert.ok(!result.lines.some((line) => line.includes('2001:db8')));
  assert.equal(result.skipped.addressFiltered, 3);
});

test('subnet filters keep only in-range addresses on mixed hostnames', () => {
  const filter = parseAddressFilter('192.236.10.0/24');
  const result = buildScanTargets(subnetModel, { addressFilters: filter.filters });
  assert.deepEqual(result.lines, ['intra.corp.example', '192.236.10.20']);
});

test('subnet filters omit referenced hostnames without an in-range address', () => {
  const filter = parseAddressFilter('192.236');
  const result = buildScanTargets(subnetModel, { addressFilters: filter.filters, includeReferenced: true });
  assert.ok(!result.lines.includes('alias.corp.example'));
  assert.deepEqual(result.lines, [
    'intra.corp.example',
    '192.236.10.20',
    '192.236.11.20',
    'mixed.corp.example',
    '192.236.12.10',
    'ns1.corp.example',
    '192.236.0.53',
  ]);
});

test('subnet filters can combine IPv4 and IPv6 ranges', () => {
  const filter = parseAddressFilter('192.236, 2001:db8::/32');
  const result = buildScanTargets(subnetModel, { addressFilters: filter.filters });
  assert.ok(result.lines.includes('intra.corp.example'));
  assert.ok(result.lines.includes('192.236.10.20'));
  assert.ok(result.lines.includes('v6.corp.example'));
  assert.ok(result.lines.includes('2001:db8::20'));
  assert.ok(!result.lines.some((line) => line.includes('203.0.113')));
});

test('creates a safe download filename', () => {
  assert.equal(scanTargetsFilename({ name: 'My Example / Prod' }), 'my-example-prod-nessus-targets.txt');
  assert.equal(scanTargetsFilename(null), 'bind-workspace-nessus-targets.txt');
});
