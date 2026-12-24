/* 等待设备按键确认的通用弹窗。
 *
 * 所有需要用户短按 BlueKey 确认键的操作（登录管理、修改 PIN、查看验证码、
 * 备份与恢复等）都共用这一个组件，页面上只创建一个实例：
 *
 *   const prompt = new BoardKeyPrompt();
 *   prompt.open({ action: "登录管理", total: 60000, onCancel: () => {...} });
 *   prompt.update(remainingMs);   // 刷新倒计时环与秒数
 *   prompt.close();
 *
 * action 渲染成「正在{action}」；title / description 可按调用点覆盖。
 */

import { isEnglish, t } from "./i18n.js";

function promptDefaults() {
    return {
        title: t("请短按 BlueKey 上确认键以确认操作", "Short-press the confirm button on BlueKey"),
        description: t(
            "按 BlueKey 上的 BOOT 或 BOOTSEL 键；如果你设置过主按键，也可以按它。必须由你在设备上按键，网页无法代替。",
            "Press BOOT or BOOTSEL on BlueKey, or your configured main button. Physical confirmation is required and cannot be done from the browser."
        ),
        cancel: t("取消", "Cancel"),
    };
}

const TEMPLATE = `
  <div class="modal-body key-wait">
    <div class="key-wait-visual" aria-hidden="true">
      <svg class="key-wait-anim" viewBox="0 0 260 168" focusable="false">
        <ellipse class="key-wait-halo" cx="130" cy="98" rx="70" ry="58"/>
        <circle class="key-wait-orbit" cx="130" cy="100" r="64"/>
        <g class="key-wait-board">
          <rect class="key-wait-board-body" x="88" y="32" width="84" height="104" rx="15"/>
          <rect class="key-wait-board-port" x="119" y="136" width="22" height="5" rx="2.5"/>
          <circle class="key-wait-led" cx="130" cy="52" r="3.4"/>
          <circle class="key-wait-keybase" cx="130" cy="100" r="27"/>
          <circle class="key-wait-ripple r1" cx="130" cy="100" r="26"/>
          <circle class="key-wait-ripple r2" cx="130" cy="100" r="26"/>
          <circle class="key-wait-ripple r3" cx="130" cy="100" r="26"/>
          <g class="key-wait-spark">
            <path d="M130 80v-9M146 86l6-6M114 86l-6-6M156 100h8M104 100h-8"/>
          </g>
          <g class="key-wait-keycap">
            <circle class="key-wait-keycap-fill" cx="130" cy="100" r="18"/>
            <text class="key-wait-keycap-label" x="130" y="103.4">BOOT</text>
          </g>
        </g>
      </svg>
    </div>
    <p class="key-wait-step"></p>
    <h2 class="key-wait-title" tabindex="-1"></h2>
    <p class="key-wait-desc"></p>
    <p class="key-wait-timer">
      <svg class="key-wait-arc" viewBox="0 0 40 40" aria-hidden="true" focusable="false">
        <circle class="key-wait-arc-track" cx="20" cy="20" r="16"/>
        <circle class="key-wait-arc-value" cx="20" cy="20" r="16" pathLength="100"/>
      </svg>
      <span class="key-wait-time" aria-live="off"></span>
    </p>
    <div class="key-wait-footer">
      <button type="button" class="key-wait-cancel"></button>
    </div>
  </div>
`;

let instanceCount = 0;

export class BoardKeyPrompt {
    #uid;
    #dialog;
    #action;
    #title;
    #desc;
    #time;
    #arc;
    #timer;
    #cancel;
    #total = 1;
    #onCancel = null;

    constructor(container = document.body) {
        this.#uid = "board-key-prompt-" + (++instanceCount);
        const dialog = document.createElement("dialog");
        dialog.id = this.#uid;
        dialog.className = "modal modal-key";
        dialog.setAttribute("aria-labelledby", this.#uid + "-title");
        dialog.setAttribute("aria-describedby", this.#uid + "-action " + this.#uid + "-desc");
        dialog.innerHTML = TEMPLATE;

        this.#dialog = dialog;
        this.#action = dialog.querySelector(".key-wait-step");
        this.#title = dialog.querySelector(".key-wait-title");
        this.#desc = dialog.querySelector(".key-wait-desc");
        this.#time = dialog.querySelector(".key-wait-time");
        this.#arc = dialog.querySelector(".key-wait-arc-value");
        this.#timer = dialog.querySelector(".key-wait-timer");
        this.#cancel = dialog.querySelector(".key-wait-cancel");

        this.#action.id = this.#uid + "-action";
        this.#title.id = this.#uid + "-title";
        this.#desc.id = this.#uid + "-desc";
        this.#cancel.textContent = promptDefaults().cancel;
        this.#cancel.addEventListener("click", () => this.#onCancel?.());
        dialog.addEventListener("cancel", (event) => {
            event.preventDefault();
            this.#onCancel?.();
        });

        container.append(dialog);
    }

    get dialog() {
        return this.#dialog;
    }

    get open() {
        return this.#dialog.open;
    }

    /**
     * @param {object} options
     * @param {string} options.action  当前操作，渲染成「正在{action}」
     * @param {string} [options.title]
     * @param {string} [options.description]
     * @param {number} options.total    本次等待的总时长（毫秒）
     * @param {() => void} [options.onCancel]  用户取消或按 Esc 时回调
     */
    open({ action, title, description, total = 0, onCancel = null } = {}) {
        const defaults = promptDefaults();
        this.#onCancel = onCancel;
        this.#total = Math.max(1, Number(total) || 0);
        this.#action.textContent = action ? (isEnglish() ? action : "正在" + action) : "";
        this.#title.textContent = title ?? defaults.title;
        this.#desc.textContent = description ?? defaults.description;
        this.#cancel.textContent = defaults.cancel;
        this.#timer.classList.remove("is-urgent");
        this.#arc.style.strokeDashoffset = "0";
        const seconds = Math.ceil(this.#total / 1000);
        this.#time.textContent = isEnglish() ? `~${seconds} s left` : `剩余约 ${seconds} 秒`;
        if (!this.#dialog.open) this.#dialog.showModal();
        this.#title.focus();
    }

    update(leftMs) {
        const left = Math.max(0, Number(leftMs) || 0);
        const seconds = Math.ceil(left / 1000);
        this.#time.textContent = isEnglish() ? `~${seconds} s left` : `剩余约 ${seconds} 秒`;
        this.#timer.classList.toggle("is-urgent", left <= 10000);
        this.#arc.style.strokeDashoffset = String(100 - Math.min(1, left / this.#total) * 100);
    }

    close() {
        this.#onCancel = null;
        if (this.#dialog.open) this.#dialog.close();
    }
}
