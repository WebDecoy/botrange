#!/usr/bin/env node
const { spawn } = require('node:child_process');
const { join } = require('node:path');
const arch = process.arch === 'x64' ? 'amd64' : process.arch;
const file = join(__dirname, 'native', process.platform + '-' + arch);
const child = spawn(file, process.argv.slice(2), { stdio: 'inherit' });
const signals = ['SIGTERM', 'SIGINT', 'SIGHUP'];
for (const signal of signals) process.on(signal, () => child.kill(signal));
child.once('error', error => {
  console.error('BotRange could not start on %s/%s: %s', process.platform, arch, error.message);
  process.exitCode = 1;
});
child.once('exit', (code, signal) => {
  if (signal) {
    process.removeAllListeners(signal);
    process.kill(process.pid, signal);
  } else {
    process.exitCode = code;
  }
});
