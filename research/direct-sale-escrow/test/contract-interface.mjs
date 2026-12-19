// Run after forge test so the source of truth is the current Solidity build.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { r7Abi } from '../tdx/permissionless/r7-abi.ts';

function compiled(source, name) {
  const path = join(process.env.FOUNDRY_OUT ?? 'out', source + '.sol', name + '.json');
  return JSON.parse(readFileSync(path, 'utf8')).abi;
}

function checkParameters(actual, expected, label, named = false) {
  assert.equal(actual.length, expected.length, label);
  expected.forEach((field, index) => {
    const value = actual[index];
    const at = label + '[' + index + ']';
    assert.equal(value.type, field.type, at);
    assert.equal(Boolean(value.indexed), Boolean(field.indexed), at);
    // Tuples are encoded from JS objects. Receipt logs are read by argument name.
    if (named) assert.equal(value.name, field.name, at);
    if (field.components) checkParameters(value.components, field.components, at, true);
  });
}

test('R7 browser and relay ABI matches the compiled escrow and registry', () => {
  const escrow = compiled('R7SteamTradeEscrow', 'R7SteamTradeEscrow');
  const registry = compiled('VerifierRegistry', 'EthereumVerifierRegistry');
  const registryCalls = new Set(['register', 'versions', 'active', 'observers', 'verify']);
  for (const item of r7Abi) {
    const target = registryCalls.has(item.name) ? registry : escrow;
    const matches = target.filter((x) => x.type === item.type && x.name === item.name);
    assert.equal(matches.length, 1, item.name);
    const [entry] = matches;
    assert.equal(entry.stateMutability, item.stateMutability, item.name);
    checkParameters(entry.inputs, item.inputs, item.name, item.type === 'event');
    if (item.type === 'function')
      checkParameters(entry.outputs, item.outputs, item.name + ' returns');
  }
});
