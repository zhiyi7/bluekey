import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

test('web flasher only connects to an already running ROM and requests a manual reset', () => {
  const script = readFileSync(new URL('./app.mjs', import.meta.url), 'utf8');
  assert.match(script, /detectChip\('no_reset',/);
  assert.doesNotMatch(script, /setSignals|default_reset|hardReset|softReset|watchdogReset/);
  assert.match(script, /松开 BOOT，只短按一次 RESET/);
  assert.match(script, /写入完成：[^`]+\$\{manualReset\}/);
  assert.match(script, /清空数据完成：[^`]+\$\{manualReset\}/);
});
