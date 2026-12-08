importScripts('engine.js');

let lastSent = 0;
function progress(lines, share, force) {
  const now = Date.now();
  if (force || now - lastSent > 100) {
    lastSent = now;
    postMessage({ type: 'progress', lines, share });
  }
}

self.onmessage = async (ev) => {
  const { files, year } = ev.data;
  try {
    const engine = LogEngine.create({ year });
    const total = files.reduce((sum, f) => sum + f.size, 0);
    let bytes = 0;
    let lines = 0;
    for (const file of files) {
      const gz = /\.gz$/i.test(file.name);
      let stream = file.stream();
      if (gz) stream = stream.pipeThrough(new DecompressionStream('gzip'));
      const reader = stream.getReader();
      const decoder = new TextDecoder('utf-8');
      let tail = '';
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        tail += decoder.decode(value, { stream: true });
        const parts = tail.split('\n');
        tail = parts.pop();
        for (const part of parts) engine.addLine(part.endsWith('\r') ? part.slice(0, -1) : part);
        lines += parts.length;
        if (tail.length > 1000000) {
          engine.addLine(tail.slice(0, 20000));
          tail = '';
        }
        bytes += value.length;
        progress(lines, gz ? null : Math.min(1, bytes / total));
      }
      tail += decoder.decode();
      if (tail) engine.addLine(tail);
    }
    progress(lines, 1, true);
    postMessage({ type: 'done', report: engine.finish() });
  } catch (e) {
    postMessage({ type: 'error', message: String((e && e.message) || e) });
  }
};
