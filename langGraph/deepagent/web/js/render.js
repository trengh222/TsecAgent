// 轻量渲染工具：创建元素 + 极简 Markdown（标题/列表/代码块/行内 code/粗体/链接）。
// 不引入任何依赖：后端只给 Markdown 文本，安全起见先转义再套格式。

export function esc(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

export function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined) n.textContent = text;
  return n;
}

/** 极简 Markdown → HTML。只支持报告里真实出现的语法。 */
export function md(src) {
  const lines = String(src ?? "").replace(/\r\n/g, "\n").split("\n");
  const out = [];
  let inFence = false, fenceBuf = [], listOpen = false;

  const closeList = () => { if (listOpen) { out.push("</ul>"); listOpen = false; } };

  for (const raw of lines) {
    const line = raw;
    if (/^```/.test(line.trim())) {
      if (!inFence) { closeList(); inFence = true; fenceBuf = []; }
      else {
        inFence = false;
        out.push(`<pre><code>${esc(fenceBuf.join("\n"))}</code></pre>`);
      }
      continue;
    }
    if (inFence) { fenceBuf.push(line); continue; }

    const h = line.match(/^(#{1,4})\s+(.*)$/);
    if (h) {
      closeList();
      const lv = Math.min(4, h[1].length);
      out.push(`<h${lv}>${inline(h[2])}</h${lv}>`);
      continue;
    }
    const li = line.match(/^\s*[-*·]\s+(.*)$/);
    if (li) {
      if (!listOpen) { out.push("<ul>"); listOpen = true; }
      out.push(`<li>${inline(li[1])}</li>`);
      continue;
    }
    if (/^\s*$/.test(line)) { closeList(); continue; }
    closeList();
    out.push(`<p>${inline(line)}</p>`);
  }
  closeList();
  if (inFence) out.push(`<pre><code>${esc(fenceBuf.join("\n"))}</code></pre>`);
  return out.join("\n");
}

function inline(s) {
  let t = esc(s);
  t = t.replace(/`([^`]+)`/g, "<code>$1</code>");
  t = t.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
  t = t.replace(/\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)/g, '<a href="$2" target="_blank" rel="noreferrer">$1</a>');
  return t;
}

export const STATUS_LABEL = {
  pending: "待测", done: "完成", found: "命中", failed: "失败",
  blocked: "⏸ 挂起", skipped: "跳过", tested: "已验证", unknown: "未知", have: "已具备",
};
