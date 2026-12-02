import test from 'node:test';
import assert from 'node:assert/strict';
import { workspaceFromFileList } from '../public/assets/js/dns/import.js';

function fakeFile(name, content, relativePath = '') {
  const file = {
    name,
    size: content.length,
    text: async () => content,
  };
  if (relativePath) file.webkitRelativePath = relativePath;
  return file;
}

test('imports multiple files from one selection into a single workspace', async () => {
  const files = [
    fakeFile('named.conf', 'zone "example.com" { type primary; file "db.example.com"; };\n'),
    fakeFile('db.example.com', '$ORIGIN example.com.\n$TTL 60\n@ IN SOA ns1.example.com. hostmaster.example.com. ( 1 3600 900 1209600 300 )\n@ IN NS ns1.example.com.\nwww IN A 192.0.2.10\n'),
    fakeFile('db.other.test', '$ORIGIN other.test.\n$TTL 60\n@ IN SOA ns1.other.test. hostmaster.other.test. ( 1 3600 900 1209600 300 )\n@ IN NS ns1.other.test.\napi IN A 198.51.100.10\n'),
  ];
  const { workspace, warnings } = await workspaceFromFileList(files);
  assert.equal(warnings.length, 0);
  assert.equal(workspace.files.length, 3);
  assert.deepEqual(workspace.files.map((file) => file.name).sort(), ['db.example.com', 'db.other.test', 'named.conf']);
  assert.equal(workspace.entry, 'named.conf');
});

test('preserves relative folder paths for multiple imported files', async () => {
  const files = [
    fakeFile('named.conf', 'include "zones/example.conf";\n', 'bind/named.conf'),
    fakeFile('example.conf', 'zone "example.com" { type primary; file "db.example.com"; };\n', 'bind/zones/example.conf'),
    fakeFile('db.example.com', '$ORIGIN example.com.\n$TTL 60\n@ IN SOA ns1.example.com. hostmaster.example.com. ( 1 3600 900 1209600 300 )\n@ IN NS ns1.example.com.\n', 'bind/zones/db.example.com'),
  ];
  const { workspace } = await workspaceFromFileList(files);
  assert.deepEqual(workspace.files.map((file) => file.path).sort(), [
    'bind/named.conf',
    'bind/zones/db.example.com',
    'bind/zones/example.conf',
  ]);
  assert.equal(workspace.name, 'bind');
});

test('keeps duplicate file names distinct inside one import', async () => {
  const files = [
    fakeFile('db.example.com', '$ORIGIN example.com.\n'),
    fakeFile('db.example.com', '$ORIGIN other.test.\n'),
  ];
  const { workspace } = await workspaceFromFileList(files);
  assert.equal(workspace.files.length, 2);
  assert.deepEqual(workspace.files.map((file) => file.path).sort(), ['db.example-2.com', 'db.example.com']);
});
