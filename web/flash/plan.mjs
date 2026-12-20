export const SECTOR = 4096;
export const APP_MAX_SIZE = 0x180000;
export const NVS_SIZE = 0xc000;
const SUPPORTED_FLASH_SIZES = [2 * 1048576, 4 * 1048576, 8 * 1048576];

export function flashLayout(flashSize) {
  const index = SUPPORTED_FLASH_SIZES.indexOf(flashSize);
  if (index < 0) throw new Error('不支持的 Flash 容量，请先确认设备容量（2 / 4 / 8 MiB）');
  const factory = index === 1;
  return {
    id: [4, 6, 5][index],
    app: factory ? 0x10000 : 0x20000,
    nvs: factory ? 0x190000 : 0x11000,
    vault: factory ? 0x19c000 : 0x1a0000,
    table: factory ? 0xf000 : 0x10000,
    // ESP-IDF's 3072-byte table; verify the installed layout before writing or erasing.
    tableDigest: ['b10b27d08114f3e04fbe884c1f863a4f', '3530d946adfa0377577a66fc6dac7d2c',
      'a0ed39f10d967fb0d34d508c94cee243'][index],
  };
}

export async function checkInstalledFlashLayout(loader, flashSize) {
  const layout = flashLayout(flashSize);
  let digest;
  try {
    digest = await loader.flashMd5sum(layout.table, 3072);
  } catch {
    throw new Error('ROM 无法校验分区表。为防止写错地址，请使用对应布局的命令行刷机流程');
  }
  // ROM returns ASCII hex, which some esptool-js versions hex-encode once more.
  if (/^(?:3[0-9]|6[1-6]|4[1-6]){32}$/i.test(digest)) {
    digest = digest.match(/../g).map(byte => String.fromCharCode(parseInt(byte, 16))).join('');
  }
  if (digest?.toLowerCase() !== layout.tableDigest) {
    throw new Error('板上分区表与所选容量或布局不匹配。网页不会迁移分区表，请先安装正确布局');
  }
}
const BLUEKEY_PUBLIC_KEY_SPKI_B64 =
  'MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEAnhhoOc6dQ1W+U641QulN' +
  'dZ3wJBTs7TxOcgeHR4b6Yotp2vUPSB8trfCCS+s+2M6AmrDJM5qVGQeG6mQd7MY3' +
  'ATPZ6i4QvYQGNkhb4l3FOtyiABpBxXBJ25pGWYfm9XGPt/5rVrE1rI7dEzJTjpUf' +
  'tSyc789TC050H6MYN6MvhvvjNlGiqG3CizcSj+/+Pf6M6+rfhSXvwXHAIPUpVx0d' +
  'BfPb+Xcy+lLMYF89FeIn/sropyGAlpODya2XUNWcS/1Ehb48qMMYgjP55ZqxCRlr' +
  '+IZIslL/SZJRDLP9Z8tGCzlrJmsjgsyNz1LFJhGDqgsb7WmfnBuVlXxZpGEaEnXK' +
  '/rj//2TqhdPTZ/A8t+MpgrygHhZdajzvIxXdw0CQUjZJxpZug6CsqZAOcF3GcGBb' +
  'eBCrB8Wnf2qi6di8ran1RDPmiRL58vpNLKTzT0HcRPmUVoyStzva8HYwHeyOObFM' +
  'g9f/8UtasrwUVd9tc23UvtDVXpaBd0sF+oLAOOeQTt6hAgMBAAE=';

const asciiDecoder = new TextDecoder('utf-8', { fatal: false });
let publicKeyPromise;

function fixedString(bytes, offset, length) {
  const slice = bytes.subarray(offset, offset + length);
  const end = slice.indexOf(0);
  return asciiDecoder.decode(end < 0 ? slice : slice.subarray(0, end)).trim();
}

function base64ToBytes(b64) {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

async function getBlueKeyPublicKey() {
  if (!publicKeyPromise) {
    publicKeyPromise = crypto.subtle.importKey(
      'spki',
      base64ToBytes(BLUEKEY_PUBLIC_KEY_SPKI_B64),
      { name: 'RSA-PSS', hash: 'SHA-256' },
      false,
      ['verify'],
    );
  }
  return publicKeyPromise;
}

export function formatSize(bytes) {
  if (!Number.isFinite(bytes) || bytes < 0) return '—';
  if (bytes >= 1024 * 1024) {
    const mib = bytes / (1024 * 1024);
    return (Number.isInteger(mib) ? mib : mib.toFixed(2)) + ' MiB';
  }
  if (bytes >= 1024) return Math.round(bytes / 1024) + ' KiB';
  return bytes + ' 字节';
}

export function inspectFirmware(image, romChipId = null) {
  const reasons = [];
  const details = {
    size: image instanceof Uint8Array ? image.length : 0,
    chipId: 0,
    chipName: '未知芯片',
    version: '',
    project: '',
    build: '',
    idf: '',
    minFlash: 0,
    layout: 0,
    compat: '',
    hasSignatureSector: false,
  };

  if (!(image instanceof Uint8Array) || image.length < 332) {
    reasons.push('这个文件太小，不是有效的 BlueKey 固件镜像。');
    return { ok: false, reasons, details };
  }

  const view = new DataView(image.buffer, image.byteOffset, image.byteLength);
  const magic = image[0];
  const segments = image[1];
  const chipId = view.getUint16(12, true);
  const hashAppended = image[23];
  const segmentLength = view.getUint32(28, true);
  const appMagic = view.getUint32(32, true);

  details.chipId = chipId;
  details.chipName = `芯片 ID ${chipId}`;
  details.version = fixedString(image, 48, 32);
  details.project = fixedString(image, 80, 32);
  details.build = [fixedString(image, 128, 16), fixedString(image, 112, 16)].filter(Boolean).join(' ');
  details.idf = fixedString(image, 144, 32);

  const boardMagic = fixedString(image, 288, 4);
  const boardVersion = image[292];
  const role = image[293];
  const layout = image[294];
  const reserved = image[295];
  const minFlash = view.getUint32(296, true);
  const compat = fixedString(image, 300, 32);

  details.layout = layout;
  details.minFlash = minFlash;
  details.compat = compat;

  if (magic !== 0xe9 || !segments || hashAppended !== 1 || segmentLength < 300 || appMagic !== 0xabcd5432) {
    reasons.push('这个文件不是有效的 ESP-IDF 应用程序镜像（可能是引导程序、分区表或损坏文件）。');
  }
  if (romChipId !== null && romChipId !== undefined && chipId !== romChipId) {
    reasons.push(`固件目标芯片为 ${details.chipName}，与当前连接的芯片 ID ${romChipId} 不匹配。`);
  }
  if (boardMagic !== 'BKIM' || boardVersion !== 1 || role !== 1 || reserved !== 0) {
    reasons.push('这个文件不是 BlueKey 主固件镜像。');
  }
  if (!SUPPORTED_FLASH_SIZES.includes(minFlash) || layout !== flashLayout(minFlash).id) {
    reasons.push('固件声明的 Flash 布局不受支持。');
  }
  if (image.length < 2 * SECTOR || image.length % SECTOR !== 0) {
    reasons.push('固件尺寸未按 4 KiB 扇区对齐或文件不完整。');
  }
  if (image.length > APP_MAX_SIZE) {
    reasons.push(`固件超过主固件槽上限（${formatSize(APP_MAX_SIZE)}）。`);
  }

  const sigOffset = image.length - SECTOR;
  if (image.length >= 2 * SECTOR && image.length % SECTOR === 0 &&
      image[sigOffset] === 0xe7 && image[sigOffset + 1] === 2) {
    details.hasSignatureSector = true;
  }

  return { ok: reasons.length === 0, reasons: [...new Set(reasons)], details };
}

export async function verifyBlueKeySignature(image) {
  if (!(image instanceof Uint8Array) || image.length < 2 * SECTOR || image.length % SECTOR !== 0) {
    return { signed: false, digestValid: false, official: false };
  }
  const sigOffset = image.length - SECTOR;
  const sigSector = image.subarray(sigOffset);
  if (sigSector[0] !== 0xe7 || sigSector[1] !== 2) {
    return { signed: false, digestValid: false, official: false };
  }
  const payload = image.subarray(0, sigOffset);
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', payload));
  const expectedDigest = sigSector.subarray(4, 36);
  const digestValid = digest.every((byte, index) => byte === expectedDigest[index]);
  if (!digestValid) {
    return { signed: true, digestValid: false, official: false };
  }
  try {
    const key = await getBlueKeyPublicKey();
    const signature = Uint8Array.from(sigSector.subarray(812, 1196)).reverse();
    const official = await crypto.subtle.verify(
      { name: 'RSA-PSS', saltLength: 32 },
      key,
      signature,
      payload,
    );
    return { signed: true, digestValid: true, official };
  } catch {
    return { signed: true, digestValid: true, official: false };
  }
}

export function eraseDataPlan(flashSize) {
  const { nvs, vault } = flashLayout(flashSize);
  return [
    { label: '设置与板端配对 (NVS)', address: nvs, size: NVS_SIZE },
    { label: '凭据保险库 (Vault)', address: vault, size: flashSize - vault },
  ];
}

export function supportedROM(info, secureMode, stub) {
  return !stub && info != null &&
    (info.flags === 0 || info.flags === 4) &&
    (!secureMode || info.flags === 4) &&
    info.flashCryptCnt === 0 &&
    Array.isArray(info.keyPurposes) && info.keyPurposes.length >= 6 &&
    info.keyPurposes.slice(0, 6).every(p => p === 0);
}

export function rejectedFlashData(error) {
  // ROM 0x04/05/07: receive, frame format, or checksum error on FLASH_DATA.
  return /write to target Flash after seq \d+ failed with status 1,[457](?:,|$)/i.test(error?.message ?? '');
}

export function isRetryableSerialError(error) {
  // Reconnect and retry only UART framing, timeout or transport instability,
  // never an explicit rejection of write bounds, layout or protection.
  return rejectedFlashData(error) ||
    /invalid head of packet|invalid escape|serial data stream stopped|no serial data|timed out|timedout|checksum/i.test(error?.message ?? '');
}
