import { Board } from "./transport.js";
import { t } from "./i18n.js";

const OPEN = 1, CLOSE = 2, READY = 3, CLOSED = 4, CONSUMED = 5, HEARTBEAT = 6;
const report = code => {
    const data = new Uint8Array(64);
    data[0] = code;
    return data;
};

export class UsbBoard extends Board {
    get carrier() { return 2; }
    get connected() { return Boolean(this.device?.opened && this.listeners); }

    async connect() {
        if (!navigator.hid) throw Error(t("请使用支持 WebHID 的桌面版 Chrome 或 Edge", "Use desktop Chrome or Edge with WebHID support"));
        [this.device] = await navigator.hid.requestDevice({ filters: [{ vendorId: 0x1209, productId: 0x0004, usagePage: 0xff42, usage: 1 }] });
        if (!this.device) throw new DOMException("No BlueKey selected", "NotFoundError");
        this.connectionStage = t("建立 USB 连接", "Opening USB connection");
        await this.device.open();
        this.listeners = new AbortController();
        const options = { signal: this.listeners.signal };
        navigator.hid.addEventListener("disconnect", event => {
            if (event.device !== this.device) return;
            this.cleanup();
            this.onDisconnect?.();
        }, options);
        this.device.addEventListener("inputreport", event => {
            const { data } = event;
            if (event.reportId || data.byteLength !== 64) return;
            const n = data.getUint8(0);
            if (n === CLOSED) {
                const error = Error(t("请先快速五击 BOOT 或 BOOTSEL 打开管理窗口", "Press BOOT or BOOTSEL five times quickly to open the management window first"));
                error.name = "ManagementWindowClosed";
                this.ack?.reject(error);
            } else if (n === this.ack?.code) {
                this.ack.resolve();
            } else if (n === CONSUMED) {
                this.pending?.finish(undefined, Error(t("设备未接受请求，请重新打开管理窗口并连接", "Request rejected. Reopen the management window and reconnect")));
            } else if (n >= 10 && n <= 63) {
                this.onFrame(new DataView(data.buffer, data.byteOffset + 1, n));
            }
        }, options);
        await this.sendAndWait(report(OPEN), READY);
        this.admitted = true;
        this.chunk = 54;
        this.connectionStage = t("验证加密管理通道", "Verifying encrypted management channel");
        const name = await this.startManagement();
        this.heartbeat = setInterval(() => {
            if (this.connected && !this.pending && !this.ack)
                void this.device.sendReport(0, report(HEARTBEAT)).catch(() => {});
        }, 15000);
        return name;
    }

    async sendAndWait(data, code) {
        let timer;
        const ack = new Promise((resolve, reject) => {
            this.ack = { code, resolve, reject };
            timer = setTimeout(() => reject(Error(t("USB 响应超时", "USB response timed out"))), 5000);
        });
        try {
            await Promise.all([ack, this.device.sendReport(0, data)]);
        } finally {
            clearTimeout(timer);
            this.ack = undefined;
        }
    }

    async writeFrame(frame, last) {
        if (!this.connected || frame.length > 63) throw Error(t("USB 通道不可用", "USB channel unavailable"));
        const data = report(frame.length);
        data.set(frame, 1);
        try {
            if (last && !this.pending) await this.sendAndWait(data, CONSUMED);
            else await this.device.sendReport(0, data);
        } finally {
            data.fill(0);
        }
    }

    cleanup() {
        clearInterval(this.heartbeat);
        this.listeners?.abort();
        this.listeners = undefined;
        this.admitted = false;
        this.clearPrivateSession();
        const error = Error(t("USB 连接已断开", "USB disconnected"));
        this.ack?.reject(error);
        this.pending?.finish(undefined, error);
    }

    async disconnect() {
        const close = this.admitted && this.connected;
        this.cleanup();
        if (close) await this.device.sendReport(0, report(CLOSE)).catch(() => {});
        if (this.device?.opened) await this.device.close().catch(() => {});
    }
}
