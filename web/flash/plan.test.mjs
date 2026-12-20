import assert from 'node:assert/strict';
import test from 'node:test';
import {
  APP_MAX_SIZE,
  checkInstalledFlashLayout,
  flashLayout,
  SECTOR,
  eraseDataPlan,
  inspectFirmware,
  isRetryableSerialError,
  rejectedFlashData,
  supportedROM,
  verifyBlueKeySignature,
} from './plan.mjs';

function makeImage({
  size = 16 * SECTOR,
  chipId = 9,
  magic = 0xe9,
  appMagic = 0xabcd5432,
  role = 1,
  layout = 6,
  minFlash = 4 * 1048576,
  compat = 'esp32-s3-supermini-v1',
  version = '0.1.1',
  signed = true,
} = {}) {
  const bytes = new Uint8Array(size);
  const view = new DataView(bytes.buffer);
  const encoder = new TextEncoder();
  bytes[0] = magic;
  bytes[1] = 2;
  view.setUint16(12, chipId, true);
  bytes[23] = 1;
  view.setUint32(28, 400, true);
  view.setUint32(32, appMagic, true);
  bytes.set(encoder.encode(version), 48);
  bytes.set(encoder.encode('bluekey'), 80);
  bytes.set(encoder.encode('08:00:00'), 112);
  bytes.set(encoder.encode('Dec 10 2026'), 128);
  bytes.set(encoder.encode('BKIM'), 288);
  bytes[292] = 1;
  bytes[293] = role;
  bytes[294] = layout;
  bytes[295] = 0;
  view.setUint32(296, minFlash, true);
  bytes.set(encoder.encode(compat), 300);
  if (signed && size >= 2 * SECTOR) {
    bytes[size - SECTOR] = 0xe7;
    bytes[size - SECTOR + 1] = 2;
  }
  return bytes;
}

test('accepts valid BlueKey images independently of chip model; writes must match the connected chip', () => {
  for (const chipId of [5, 9, 42]) {
    const image = makeImage({ chipId, compat: 'board-release-v1' });
    const result = inspectFirmware(image, chipId);
    assert.equal(result.ok, true);
    assert.equal(result.details.version, '0.1.1');
    assert.equal(result.details.minFlash, 4 * 1048576);
    assert.equal(result.details.hasSignatureSector, true);
    assert.equal(inspectFirmware(image, chipId + 1).ok, false);
  }
  assert.equal(inspectFirmware(makeImage({ chipId: 5, layout: 4, minFlash: 2 * 1048576 }), 5).ok, true);
});

test('inspectFirmware rejects non-app, wrong layout, oversized, or unaligned images', () => {
  assert.equal(inspectFirmware(new Uint8Array(100)).ok, false);
  assert.equal(inspectFirmware(makeImage({ magic: 0x00 })).ok, false);
  assert.equal(inspectFirmware(makeImage({ appMagic: 0x12345678 })).ok, false);
  assert.equal(inspectFirmware(makeImage({ role: 2 })).ok, false);
  assert.equal(inspectFirmware(makeImage({ layout: 4, minFlash: 4 * 1048576 })).ok, false);
  assert.equal(inspectFirmware(makeImage({ layout: 5, minFlash: 4 * 1048576 })).ok, false);
  assert.equal(inspectFirmware(makeImage({ layout: 5, minFlash: 8 * 1048576 })).ok, true);
  assert.equal(inspectFirmware(makeImage({ size: APP_MAX_SIZE + SECTOR })).ok, false);
  assert.equal(inspectFirmware(makeImage({ size: 16 * SECTOR + 1 })).ok, false);
});

test('verifyBlueKeySignature detects tampered digest in signature sector', async () => {
  const image = makeImage();
  const payload = image.subarray(0, image.length - SECTOR);
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', payload));
  image.set(digest, image.length - SECTOR + 4);
  const validDigest = await verifyBlueKeySignature(image);
  assert.equal(validDigest.signed, true);
  assert.equal(validDigest.digestValid, true);
  assert.equal(validDigest.official, false);

  image[500] ^= 0xff;
  const tampered = await verifyBlueKeySignature(image);
  assert.equal(tampered.signed, true);
  assert.equal(tampered.digestValid, false);
});

test('eraseDataPlan excludes app, bootloader and partition table for all layouts', () => {
  for (const [mib, app, table, nvs, vault] of [
    [2, 0x20000, 0x10000, 0x11000, 0x1a0000],
    [4, 0x10000, 0xf000, 0x190000, 0x19c000],
    [8, 0x20000, 0x10000, 0x11000, 0x1a0000],
  ]) {
    const capacity = mib * 1048576;
    assert.equal(flashLayout(capacity).app, app);
    assert.equal(flashLayout(capacity).table, table);
    assert.deepEqual(eraseDataPlan(capacity).map(x => [x.address, x.size]),
      [[nvs, 48 * 1024], [vault, capacity - vault]]);
  }
  assert.throws(() => eraseDataPlan(1048576));
});

test('ROM layout preflight rejects legacy 4 MiB, wrong capacity and unreadable layouts', async () => {
  const mib = 4 * 1048576;
  const digest = '3530d946adfa0377577a66fc6dac7d2c';
  await checkInstalledFlashLayout({ async flashMd5sum(address, length) {
    assert.equal(address, 0xf000);
    assert.equal(length, 3072);
    return Buffer.from(digest).toString('hex');
  } }, mib);
  await assert.rejects(checkInstalledFlashLayout({ async flashMd5sum() {
    return '00000000000000000000000000000000';
  } }, mib), /不匹配/);
  await assert.rejects(checkInstalledFlashLayout({ async flashMd5sum() { throw Error('ROM denied'); } }, mib), /无法校验/);
  await assert.rejects(checkInstalledFlashLayout({ async flashMd5sum() { return digest; } }, 8 * 1048576), /不匹配/);
});

test('supportedROM uses the ROM security state, not a chip allowlist and rejects stub or encrypted devices', () => {
  const base = { chipId: 9, flags: 4, flashCryptCnt: 0, keyPurposes: [0, 0, 0, 0, 0, 0] };
  assert.equal(supportedROM(base, true, false), true);
  assert.equal(supportedROM({ ...base, chipId: 9, flags: 0 }, false, false), true);
  assert.equal(supportedROM({ ...base, chipId: 5 }, true, false), true);
  assert.equal(supportedROM({ ...base, chipId: 42 }, true, false), true);
  for (const bad of [
    { flags: 5 },
    { flashCryptCnt: 1 },
    { keyPurposes: [1, 0, 0, 0, 0, 0] },
  ]) {
    assert.equal(supportedROM({ ...base, ...bad }, true, false), false);
  }
  assert.equal(supportedROM(base, true, true), false);
});

test('fall back only on UART transport errors, not write-range and protection decisions', () => {
  assert.equal(isRetryableSerialError(Error('Invalid head of packet (0x78)')), true);
  assert.equal(isRetryableSerialError(Error('Serial data stream stopped')), true);
  assert.equal(rejectedFlashData(Error('Failed to write to target Flash after seq 11 failed with status 1,5')), true);
  assert.equal(rejectedFlashData(Error('Failed to write to target Flash after seq 11 failed with status 1,8')), false);
  assert.equal(rejectedFlashData(Error('Failed to enter Flash download mode failed with status 1,5')), false);
  assert.equal(isRetryableSerialError(Error('Failed to enter Flash download mode failed with status 1,6')), false);
  assert.equal(isRetryableSerialError(Error('ROM 安全状态已变化')), false);
});
