import { ESPLoader, Transport } from './esptool.mjs';
import {
  checkInstalledFlashLayout,
  flashLayout,
  eraseDataPlan,
  formatSize,
  inspectFirmware,
  isRetryableSerialError,
  rejectedFlashData,
  supportedROM,
  verifyBlueKeySignature,
} from './plan.mjs';

const root = document.getElementById('usb-flash');
const progressModal = document.getElementById('flash-progress');
const el = id => (root.querySelector(`[data-flash="${id}"]`) ?? progressModal?.querySelector(`[data-flash="${id}"]`));
const put = (id, value) => { const node = el(id); if (node) node.textContent = value; };
const hex = n => '0x' + n.toString(16).padStart(6, '0');
const manualReset = "请松开 BOOT，只短按一次 RESET，手动启动。";
const preventExit = event => { event.preventDefault(); event.returnValue = ''; };

const progress = value => {
  const clamped = Math.max(0, Math.min(100, Math.floor(value)));
  const bar = el('progress');
  if (bar) bar.value = clamped;
  put('percent', `${clamped}%`);
};

const showProgressOverlay = (visible, stageText = '') => {
  if (!progressModal) return;
  progressModal.hidden = !visible;
  if (stageText) put('stage', stageText);
};

const say = text => {
  put('status', text);
  if (progressModal && !progressModal.hidden) put('stage', text);
};

const deviceBadge = (label, state) => {
  if (!root.hidden) {
    document.getElementById('device').textContent = label;
    document.getElementById('device-pill').dataset.state = state;
  }
  const dot = el('dot');
  if (dot) dot.classList.toggle('is-offline', state !== 'online');
  put('session-label', state === 'online' ? 'USB 已连接' : state === 'connecting' ? '正在连接 USB…' : 'USB 尚未连接');
};

const filters = [
  { usbVendorId: 0x1a86, usbProductId: 0x7523 },
  { usbVendorId: 0x303a, usbProductId: 0x1001 },
];

const matches = port => filters.some(filter => {
  const info = port.getInfo();
  return info.usbVendorId === filter.usbVendorId && info.usbProductId === filter.usbProductId;
});

const supported = window.isSecureContext && !!navigator.serial;
const fingerprint = x => JSON.stringify([x.flags, x.flashCryptCnt, x.keyPurposes, x.chipId, x.apiVersion]);
const uartRates = [2000000, 1500000, 1000000, 921600, 460800, 230400];

let session;
let busy = false;
let selectedFile; // { name, bytes, result, signature }

function selectedFlashSize() {
  return Number(el('flash-size').value) || 4 * 1048576;
}

function words(...values) {
  const bytes = new Uint8Array(4 * values.length);
  const view = new DataView(bytes.buffer);
  values.forEach((value, index) => view.setUint32(index * 4, value, true));
  return bytes;
}

function updateEraseRanges() {
  try {
    const plan = eraseDataPlan(selectedFlashSize());
    put('fact-offset', hex(flashLayout(selectedFlashSize()).app));
    put('erase-ranges', plan.map(x => `${x.label} ${hex(x.address)}–${hex(x.address + x.size - 1)}（${formatSize(x.size)}）`).join('、'));
  } catch {
    put('erase-ranges', '请选择有效容量');
  }
}

function renderFileDetails() {
  const summary = el('file-summary');
  const reasonsBox = el('file-reasons');
  const infoGrid = el('file-info');
  const dropZone = document.getElementById('flash-drop');
  if (!selectedFile) {
    put('file-name', '未选择文件');
    dropZone?.classList.remove('is-loaded');
    summary.hidden = true;
    reasonsBox.hidden = true;
    return;
  }

  put('file-name', selectedFile.name);
  const { bytes, result, signature } = selectedFile;
  const { details } = result;
  const flashSize = selectedFlashSize();
  const reasons = [...result.reasons];

  if (result.ok && details.minFlash !== flashSize) {
    reasons.push(`这个固件要求 ${formatSize(details.minFlash)} Flash，当前所选设备容量为 ${formatSize(flashSize)}。`);
  }
  if (signature.signed && !signature.digestValid) {
    reasons.push('固件签名扇区里的摘要与镜像内容不一致，文件可能已损坏。');
  }

  let sigLabel = '未附带签名扇区';
  if (signature.signed) {
    if (!signature.digestValid) sigLabel = '签名扇区摘要校验失败';
    else if (signature.official) sigLabel = 'BlueKey 公钥验签通过';
    else sigLabel = '已附带签名扇区（非项目公钥）';
  }

  const rows = [
    ['文件', selectedFile.name],
    ['版本', details.version || '—'],
    ['构建时间', details.build || '—'],
    ['目标芯片', `${details.chipName}${details.compat ? `（${details.compat}）` : ''}`],
    ['布局要求', details.minFlash ? `${formatSize(details.minFlash)} · 写入 ${hex(flashLayout(flashSize).app)}` : hex(flashLayout(flashSize).app)],
    ['文件大小', formatSize(bytes.length)],
    ['签名校验', sigLabel],
  ];

  infoGrid.replaceChildren(...rows.flatMap(([label, value]) => {
    const dt = document.createElement('dt');
    dt.textContent = label;
    const dd = document.createElement('dd');
    dd.textContent = value;
    return [dt, dd];
  }));
  summary.hidden = false;

  const canUse = reasons.length === 0;
  selectedFile.usable = canUse;
  dropZone?.classList.add('is-loaded');
  dropZone?.classList.toggle('is-invalid', !canUse);
  reasonsBox.hidden = canUse;
  if (!canUse) {
    const ul = reasonsBox.querySelector('ul');
    ul.replaceChildren(...reasons.map(reason => {
      const li = document.createElement('li');
      li.textContent = reason;
      return li;
    }));
  }
}

function controls() {
  for (const id of ['connect', 'all']) {
    const button = el(id);
    if (button) button.disabled = !supported || busy || !!session;
  }
  el('connect').hidden = !!session;
  el('disconnect').hidden = !session;
  el('disconnect').disabled = busy || !session;
  el('help').hidden = !!session;
  el('flash-size').disabled = busy;
  el('file').disabled = busy;
  el('confirm').disabled = busy;
  el('erase-confirm').disabled = busy;
  root.dataset.busy = String(busy);
  updateEraseRanges();

  const fileUsable = Boolean(selectedFile?.usable);
  el('write').disabled = !session || busy || !fileUsable || !el('confirm').checked;
  el('erase').disabled = !session || busy || !el('erase-confirm').checked;
}

class RomLoader extends ESPLoader {
  async flashBlock(data, sequence, timeout) {
    for (let attempt = 0; ; attempt++) {
      try { return await super.flashBlock(data, sequence, timeout); }
      catch (error) {
        if (attempt === 2 || !rejectedFlashData(error)) throw error;
      }
    }
  }
}

async function disconnect() {
  const active = session;
  session = undefined;
  if (active) {
    await active.loader.transport.disconnect().catch(() => {});
  }
  deviceBadge('尚未连接', 'offline');
  put('fact-chip', '未连接');
  put('fact-baud', '—');
}

async function openROM(port, { below = Infinity, expected = null, trace = [] } = {}) {
  const { usbVendorId, usbProductId } = port.getInfo();
  const knownUart = usbVendorId === 0x1a86 && usbProductId === 0x7523;
  const allowFast = knownUart;
  const terminal = { clean() {}, writeLine() {}, write() {} };

  async function readROM(baud, reconnect = false) {
    const transport = new Transport(port);
    const loader = new RomLoader({ transport, baudrate: baud, romBaudrate: baud, terminal });
    try {
      await loader.detectChip('no_reset', baud === 115200 ? 4 : 1);
      const info = await loader.getSecurityInfo(false);
      const baseline = fingerprint(info);
      if (!supportedROM(info, loader.secureDownloadMode, loader.IS_STUB) || (expected && baseline !== expected)) {
        const error = Error(`ROM 摘要不匹配（芯片 ${info.chipId}，标志 ${info.flags}）`);
        if (baud === 115200) error.targetMismatch = true;
        throw error;
      }
      for (let i = 0; baud > 115200 && i < 3; i++) {
        if (fingerprint(await loader.getSecurityInfo(false)) !== baseline) {
          throw Error('高速串口未能稳定读取同一 ROM 摘要');
        }
      }
      if (reconnect && expected !== baseline) throw Error('重连后的 ROM 状态不一致');
      return { loader, port, baseline, baud, info, trace };
    } catch (error) {
      if (port.readable || port.writable) await transport.disconnect().catch(() => {});
      throw error;
    }
  }

  let slow = await readROM(115200, expected !== null);
  if (!allowFast || below <= 230400) return slow;
  const baseline = expected = slow.baseline;
  await slow.loader.transport.disconnect();

  for (const baud of uartRates.filter(rate => rate < below)) {
    say(`正在以 ${baud.toLocaleString()} 波特确认芯片 ROM…`);
    try {
      const fast = await readROM(baud, true);
      trace.push(`${baud}：ROM 高速握手通过`);
      return fast;
    } catch (error) {
      trace.push(`${baud}：直接握手未通过（${error.message}）`);
    }

    try {
      slow = await readROM(115200, true);
      const { loader } = slow;
      await loader.command(loader.ESP_CHANGE_BAUDRATE, words(baud, 0));
      await loader.transport.changeBaudrate(baud);
      await loader.transport.drainInput(50, 250);
      for (let i = 0; i < 3; i++) {
        const x = await loader.getSecurityInfo(false);
        if (!supportedROM(x, loader.secureDownloadMode, loader.IS_STUB) || fingerprint(x) !== baseline) {
          throw Error('换速后的 ROM 摘要未确认');
        }
      }
      trace.push(`${baud}：显式换速通过`);
      return { ...slow, baud };
    } catch (error) {
      trace.push(`${baud}：显式换速未通过（${error.message}）`);
      if (port.readable || port.writable) await slow.loader.transport.disconnect().catch(() => {});
      if (error.targetMismatch) throw error;
    }
  }
  return readROM(115200, true);
}

async function selectFirmwareFile(file) {
  if (file.size > 4 * 1024 * 1024) {
    throw Error('固件文件超过 4 MiB，不可能是有效的主固件镜像。');
  }
  const bytes = new Uint8Array(await file.arrayBuffer());
  const result = inspectFirmware(bytes, session?.info.chipId ?? null);
  const signature = await verifyBlueKeySignature(bytes);
  selectedFile = { name: file.name, bytes, result, signature, usable: false };
  if (result.details.minFlash && [2 * 1048576, 4 * 1048576, 8 * 1048576].includes(result.details.minFlash)) {
    el('flash-size').value = String(result.details.minFlash);
  }
  el('confirm').checked = false;
  renderFileDetails();
  controls();
  if (selectedFile.usable) {
    say(session
      ? `已加载固件 ${file.name}（${result.details.version || '未知版本'}），确认后可刷写。`
      : `已加载固件 ${file.name}（${result.details.version || '未知版本'}），请连接设备。`);
  } else {
    say('所选固件未通过检查，请查看原因后更换文件。');
  }
}

async function connect(kind) {
  busy = true;
  el('confirm').checked = false;
  el('erase-confirm').checked = false;
  progress(0);
  put('device', '尚未连接');
  put('rom', '—');
  put('fact-chip', '正在连接…');
  put('fact-baud', '—');
  controls();
  say('正在连接芯片 ROM…');
  deviceBadge('正在连接 USB…', 'connecting');
  try {
    const granted = kind !== 'all' ? (await navigator.serial.getPorts()).filter(matches) : [];
    const port = granted.length === 1 ? granted[0] :
      await navigator.serial.requestPort(kind === 'all' ? {} : { filters });
    if (!port.getInfo().usbVendorId) throw Error('所选不是 USB 串口');
    session = await openROM(port);
    const { info, baud, trace } = session;
    el('log').textContent = trace.join('\n');
    deviceBadge('BlueKey USB 已连接', 'online');
    const { usbVendorId, usbProductId } = port.getInfo();
    const chipName = session.loader.chip?.CHIP_NAME ?? `芯片 ${info.chipId}`;
    const romKind = info.flags === 4 ? '安全下载模式' : 'ROM 下载模式';
    put('device', `${chipName} ROM · USB ${usbVendorId.toString(16).padStart(4, '0')}:${usbProductId?.toString(16).padStart(4, '0') ?? '未知'}`);
    put('rom', `${romKind} · ROM API ${info.apiVersion ?? '未知'} · Secure Boot 与 Flash Encryption 未开启`);
    put('fact-chip', `${chipName} · ${romKind}`);
    put('fact-baud', `${baud.toLocaleString()} 波特`);

    if (selectedFile) {
      selectedFile.result = inspectFirmware(selectedFile.bytes, info.chipId);
      renderFileDetails();
    }
    say(`已连接 ${chipName}（${baud.toLocaleString()} 波特），请核对固件或选择清空数据。`);
  } catch (error) {
    deviceBadge('尚未连接', 'offline');
    put('fact-chip', '未连接');
    put('fact-baud', '—');
    el('help').open = true;
    say(error.name === 'NotFoundError' ? '未选择串口；可以试试「显示所有 USB 串口」。' :
      `未能进入受支持的 ROM 下载模式：${error.message}。确认数据线、关闭占用串口的工具，并先按住 BOOT、短按 RESET、松开 BOOT，再连接。`);
  } finally {
    busy = false;
    controls();
  }
}

async function flashMain() {
  if (busy || !session || !selectedFile?.usable || !el('confirm').checked) return;
  busy = true;
  window.addEventListener('beforeunload', preventExit);
  const flashSize = selectedFlashSize();
  const { bytes, result, name } = selectedFile;
  const appOffset = flashLayout(flashSize).app;
  const { port, baseline, trace } = session;
  let written = false;

  controls();
  progress(0);
  showProgressOverlay(true, '正在准备写入主固件…');
  try {
    const start = performance.now();
    for (;;) {
      const { loader, baud } = session;
      progress(0);
      try {
        if (fingerprint(await loader.getSecurityInfo(false)) !== baseline) throw Error('ROM 安全状态已变化');
        await loader.flashSpiAttach(0);
        await loader.checkCommand('set ROM SPI parameters', 0x0b,
          words(0, flashSize, 65536, 4096, 256, 0xffff));
        await checkInstalledFlashLayout(loader, flashSize);
        loader.FLASH_WRITE_SIZE = baud > 921600 ? 0x200 : 0x400;
        say(`正在向 ${hex(appOffset)} 写入主固件（${baud.toLocaleString()} 波特）…`);
        await loader.writeFlash({
          fileArray: [{ address: appOffset, data: bytes }],
          flashSize: 'keep',
          flashMode: 'keep',
          flashFreq: 'keep',
          eraseAll: false,
          compress: false,
          reportProgress: (_index, writtenBytes) => progress(Math.min(99, 100 * writtenBytes / bytes.length)),
        });
        break;
      } catch (error) {
        if (baud <= 115200 || !isRetryableSerialError(error)) throw error;
        trace.push(`${baud}：固件写入未完成（${error.message}），降速`);
        say(`串口在 ${baud.toLocaleString()} 波特下不稳定，正在降低速率重试…`);
        await loader.transport.disconnect().catch(() => {});
        session = await openROM(port, { below: baud, expected: baseline, trace });
      }
    }

    const transferSeconds = Math.round((performance.now() - start) / 1000);
    written = true;
    if (fingerprint(await session.loader.getSecurityInfo(false)) !== baseline) {
      throw Error('ROM 安全状态异常，请勿复位');
    }
    el('log').textContent = trace.join('\n');
    progress(100);
    say(`写入完成：ROM 已接受 ${name}（${result.details.version || '未知版本'}），耗时 ${transferSeconds} 秒。${manualReset}`);
  } catch (error) {
    say(`${written ? 'ROM 已接受写入，但启动未确认' : '刷写没有完成'}：${error.message}。`);
  } finally {
    showProgressOverlay(false);
    await disconnect().catch(() => {});
    window.removeEventListener('beforeunload', preventExit);
    busy = false;
    el('confirm').checked = false;
    controls();
  }
}

async function eraseUserData() {
  if (busy || !session || !el('erase-confirm').checked) return;
  const flashSize = selectedFlashSize();
  const plan = eraseDataPlan(flashSize);
  busy = true;
  window.addEventListener('beforeunload', preventExit);
  const { baseline } = session;
  let erased = false;

  controls();
  progress(0);
  showProgressOverlay(true, '正在通过 USB 命令清空设备数据…');
  try {
    const { loader } = session;
    if (fingerprint(await loader.getSecurityInfo(false)) !== baseline) throw Error('ROM 安全状态已变化');
    await loader.flashSpiAttach(0);
    await loader.checkCommand('set ROM SPI parameters', 0x0b,
      words(0, flashSize, 65536, 4096, 256, 0xffff));

    await checkInstalledFlashLayout(loader, flashSize);
    for (const [index, region] of plan.entries()) {
      say(`正在擦除 ${region.label}…`);
      await loader.flashBegin(region.size, region.address);
      progress(((index + 1) / plan.length) * 90);
    }

    erased = true;
    if (fingerprint(await loader.getSecurityInfo(false)) !== baseline) {
      throw Error('ROM 安全状态异常，请勿复位');
    }
    progress(100);
    say(`清空数据完成：NVS 设置、板端配对与 Vault 凭据已擦除。${manualReset}`);
  } catch (error) {
    say(`${erased ? '数据区已擦除，但安全状态复核未通过' : '清空数据失败'}：${error.message}。`);
  } finally {
    showProgressOverlay(false);
    await disconnect().catch(() => {});
    window.removeEventListener('beforeunload', preventExit);
    busy = false;
    el('erase-confirm').checked = false;
    controls();
  }
}

for (const [id, kind] of [['connect', 'known'], ['all', 'all']]) {
  el(id).onclick = () => connect(kind);
}

el('disconnect').onclick = async () => {
  busy = true;
  controls();
  try {
    await disconnect();
    put('device', '串口已断开');
    put('rom', '—');
    say('串口已断开。');
  } catch (error) {
    say('串口关闭失败：' + error.message);
  } finally {
    busy = false;
    controls();
  }
};

el('file').onchange = event => {
  const file = event.currentTarget.files?.[0];
  event.currentTarget.value = '';
  if (!file) return;
  void selectFirmwareFile(file).catch(error => say(error.message));
};

const dropZone = document.getElementById('flash-drop');
let dragDepth = 0;
for (const type of ['dragenter', 'dragover']) {
  dropZone.addEventListener(type, event => {
    event.preventDefault();
    event.stopPropagation();
    if (event.dataTransfer) event.dataTransfer.dropEffect = 'copy';
    if (type === 'dragenter') dragDepth++;
    dropZone.classList.add('is-dragging');
  });
}
dropZone.addEventListener('dragleave', event => {
  event.preventDefault();
  dragDepth = Math.max(0, dragDepth - 1);
  if (!dragDepth) dropZone.classList.remove('is-dragging');
});
dropZone.addEventListener('drop', event => {
  event.preventDefault();
  event.stopPropagation();
  dragDepth = 0;
  dropZone.classList.remove('is-dragging');
  if (busy) return;
  const file = event.dataTransfer?.files?.[0];
  if (!file) return;
  void selectFirmwareFile(file).catch(error => say(error.message));
});
for (const type of ['dragover', 'drop']) {
  document.addEventListener(type, event => {
    if (!root.hidden) event.preventDefault();
  });
}

el('flash-size').onchange = () => {
  if (selectedFile) renderFileDetails();
  el('confirm').checked = false;
  controls();
};
el('confirm').onchange = controls;
el('erase-confirm').onchange = controls;
el('write').onclick = flashMain;
el('erase').onclick = eraseUserData;

controls();
say(supported
  ? '请连接 USB，或直接把主固件（.bin）拖入上方区域。'
  : '此浏览器或网址不支持 Web Serial。请使用桌面 Chrome / Edge，经 HTTPS 或本机地址打开。');
