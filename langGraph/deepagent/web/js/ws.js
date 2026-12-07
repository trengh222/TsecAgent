// WebSocket 客户端：自动重连 + 事件回调。协议见 docs §37（后端 chat_server.py）。
export class WSClient {
  constructor(sid, handlers = {}) {
    this.sid = sid;
    this.handlers = handlers;
    this.ws = null;
    this.retry = 0;
    this.closedByUser = false;
  }

  url() {
    const proto = location.protocol === "https:" ? "wss" : "ws";
    const token = new URLSearchParams(location.search).get("token");
    return `${proto}://${location.host}/ws/${encodeURIComponent(this.sid)}` + (token ? `?token=${encodeURIComponent(token)}` : "");
  }

  connect() {
    this.closedByUser = false;
    try {
      this.ws = new WebSocket(this.url());
    } catch (e) {
      this.scheduleReconnect();
      return;
    }
    this.ws.onopen = () => {
      this.retry = 0;
      this.handlers.onOpen?.();
    };
    this.ws.onclose = () => {
      this.handlers.onClose?.();
      if (!this.closedByUser) this.scheduleReconnect();
    };
    this.ws.onerror = () => { /* onclose 会跟进 */ };
    this.ws.onmessage = (ev) => {
      let data;
      try { data = JSON.parse(ev.data); } catch { return; }
      this.handlers.onEvent?.(data);
    };
  }

  scheduleReconnect() {
    const delay = Math.min(15000, 500 * Math.pow(1.6, this.retry++));
    setTimeout(() => this.connect(), delay);
  }

  send(obj) {
    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify(obj));
      return true;
    }
    return false;
  }

  close() {
    this.closedByUser = true;
    try { this.ws?.close(); } catch { /* ignore */ }
  }
}
