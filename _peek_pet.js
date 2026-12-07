const fs = require('fs');
const p = 'F:/Coopanion/data/home/companion/data/session-main.jsonl';
const lines = fs.readFileSync(p, 'utf8').split(/\r?\n/).filter(Boolean);
const out = [];
for (const line of lines) {
  let rec;
  try { rec = JSON.parse(line); } catch { continue; }
  const item = rec.item;
  if (!item || item.type !== 'message' || item.role !== 'user') continue;
  const text = (item.content || []).map(c => c.text || '').join('\n').trim();
  if (!text) continue;
  if (text.startsWith('[system]')) continue;
  out.push({ ts: rec.ts || rec.at || '', text });
}
console.log('non-system user msgs:', out.length);
for (const m of out.slice(-12)) {
  const t = m.text.length > 700 ? m.text.slice(0, 700) + ' …[cut]' : m.text;
  console.log('\n===== ' + m.ts + ' =====\n' + t);
}
