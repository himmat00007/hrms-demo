// pm2 start deploy/ecosystem.config.cjs   (set TS_IP to the box's Tailscale IP)
const TS_IP = process.env.TS_IP || '100.77.110.121';
module.exports = {
  apps: [
    {
      name: 'hrms-demo',
      script: 'src/server.js',
      cwd: __dirname + '/..',
      node_args: '--env-file=.env',
      exp_backoff_restart_delay: 2000,
    },
    {
      name: 'hrms-forward',
      script: 'scripts/tcp-forward.js',
      cwd: __dirname + '/..',
      exp_backoff_restart_delay: 2000,
      env: { FORWARDS: `${TS_IP}:3105=127.0.0.1:3105,${TS_IP}:27020=127.0.0.1:27020,${TS_IP}:8200=127.0.0.1:8200` },
    },
  ],
};
