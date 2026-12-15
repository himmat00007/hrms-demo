// Exposes local-only services on one extra address (e.g. the Tailscale IP) without binding them to 0.0.0.0.
// FORWARDS="100.x.y.z:3105=127.0.0.1:3105,100.x.y.z:27020=127.0.0.1:27020"
// Exits if an address can't be bound (e.g. Tailscale not up yet); pm2 restarts it with backoff.
import net from 'node:net';

for (const pair of (process.env.FORWARDS || '').split(',').filter(Boolean)) {
  const [from, to] = pair.split('=');
  const [fh, fp] = from.split(/:(?=\d+$)/);
  const [th, tp] = to.split(/:(?=\d+$)/);
  net
    .createServer((c) => {
      const u = net.connect(Number(tp), th);
      c.pipe(u).pipe(c);
      const end = () => { c.destroy(); u.destroy(); };
      c.on('error', end); u.on('error', end);
    })
    .on('error', (e) => { console.error(`${from}: ${e.message}`); process.exit(1); })
    .listen(Number(fp), fh, () => console.log(`${from} → ${to}`));
}
