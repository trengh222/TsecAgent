const fs = require('fs');
const z = require('zlib');
const path = require('path');

const base = 'C:/Users/杨宇豪/.dsh/sessions/--C-Users-~6768~5B87~8C6A-Downloads-TsecAgent-yhtt-TsecAgent-yhtt--';

function decompressAll(file) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    const d = z.createZstdDecompress();
    d.on('data', c => chunks.push(c));
    d.on('end', () => resolve(Buffer.concat(chunks)));
    d.on('error', reject);
    fs.createReadStream(file).pipe(d);
  });
}

(async () => {
  const ids = process.argv.slice(2);
  for (const id of ids) {
    const f = path.join(base, id, 'session.v4.jsonl.zstd');
    if (!fs.existsSync(f)) { console.log('MISSING', id); continue; }
    const buf = await decompressAll(f);
    const lines = buf.toString('utf8').split(/\r?\n/).filter(Boolean);
    let hits = 0;
    let firstTs = '', lastTs = '';
    const userMsgs = [];
    for (const l of lines) {
      let r;
      try { r = JSON.parse(l); } catch { continue; }
      const s = JSON.stringify(r);
      const m2 = s.match(/"(?:ts|at|timestamp)":"?([^",}]+)"?/);
      if (m2) { if (!firstTs) firstTs = m2[1]; lastTs = m2[1]; }
      if (s.includes('交接')) hits++;
      const it = r.item || r;
      if (it.type === 'message' && it.role === 'user') {
        const t = (it.content || []).map(c => c.text || '').join(' ').trim();
        if (t && !t.startsWith('[system]') && !t.startsWith('Time sampled')) {
          userMsgs.push(t.replace(/\s+/g, ' ').slice(0, 200));
        }
      }
    }
    console.log('\n===== ' + id + ' bytes=' + buf.length + ' lines=' + lines.length + ' hits(交接)=' + hits + ' first=' + firstTs + ' last=' + lastTs);
    console.log('user msgs total=' + userMsgs.length + ', last 8:');
    for (const u of userMsgs.slice(-8)) console.log('  - ' + u);
  }
})();
