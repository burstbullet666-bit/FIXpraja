import net from "node:net";
import { EventEmitter } from "node:events";

export class HexStrikeKillSwitch extends EventEmitter {
  constructor(host, port, intervalMs = 5000) {
    super();
    this.host = host;
    this.port = port;
    this.intervalMs = intervalMs;
    this.online = false;
    this._timer = null;
  }

  checkOnce(timeoutMs = 2000) {
    return new Promise((resolve) => {
      const sock = net.createConnection({ host: this.host, port: this.port });
      let settled = false;
      const done = (ok) => {
        if (settled) return;
        settled = true;
        sock.destroy();
        resolve(ok);
      };
      sock.setTimeout(timeoutMs);
      sock.once("connect", () => done(true));
      sock.once("timeout", () => done(false));
      sock.once("error", () => done(false));
    });
  }

  async start() {
    this.online = await this.checkOnce();
    this._timer = setInterval(async () => {
      const next = await this.checkOnce();
      if (next !== this.online) {
        this.online = next;
        this.emit("change", next);
      }
    }, this.intervalMs);
    this._timer.unref();
    return this.online;
  }

  stop() {
    if (this._timer) clearInterval(this._timer);
  }
}
