#!/usr/bin/env node
'use strict';
// The npm package carries no binaries. On first run this downloads the
// release archive for this machine from GitHub, checks it against the
// SHA-256 recorded in the package when it was published, and keeps the
// binary in a per-version cache. Later runs start the cached binary.
const crypto = require('node:crypto');
const fs = require('node:fs');
const https = require('node:https');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawn } = require('node:child_process');
const { version } = require('./package.json');
const checksums = require('./checksums.json');

const platform = process.platform;
const arch = { x64: 'amd64', arm64: 'arm64' }[process.arch];

function fail(message) {
  console.error('botrange: ' + message);
  process.exit(1);
}

function cacheRoot() {
  if (process.env.BOTRANGE_CACHE_DIR) return process.env.BOTRANGE_CACHE_DIR;
  if (platform === 'darwin') return path.join(os.homedir(), 'Library', 'Caches', 'botrange');
  return path.join(process.env.XDG_CACHE_HOME || path.join(os.homedir(), '.cache'), 'botrange');
}

function get(url, redirects = 5) {
  if (url.startsWith('file://')) return Promise.resolve(fs.readFileSync(new URL(url)));
  return new Promise((resolve, reject) => {
    https.get(url, { headers: { 'User-Agent': 'botrange-npm/' + version } }, response => {
      const { statusCode, headers } = response;
      if (statusCode >= 300 && statusCode < 400 && headers.location && redirects > 0) {
        response.resume();
        resolve(get(new URL(headers.location, url).toString(), redirects - 1));
        return;
      }
      if (statusCode !== 200) {
        response.resume();
        reject(new Error('HTTP ' + statusCode + ' from ' + url));
        return;
      }
      const chunks = [];
      response.on('data', chunk => chunks.push(chunk));
      response.on('end', () => resolve(Buffer.concat(chunks)));
      response.on('error', reject);
    }).on('error', reject);
  });
}

async function install(dir, binary) {
  const archive = 'botrange_' + version + '_' + platform + '_' + arch + '.tar.gz';
  const expected = checksums[archive];
  if (!expected) fail('this package records no checksum for ' + archive);
  const base = process.env.BOTRANGE_DOWNLOAD_BASE || 'https://github.com/WebDecoy/botrange/releases/download/v' + version;
  console.error('botrange: downloading ' + archive + ' from GitHub (first run only)');
  let data;
  try {
    data = await get(base + '/' + archive);
  } catch (error) {
    fail('could not download ' + archive + ': ' + error.message + '\nInstall another way: https://github.com/WebDecoy/botrange#install');
  }
  const actual = crypto.createHash('sha256').update(data).digest('hex');
  if (actual !== expected) fail(archive + ' does not match its recorded checksum; nothing was installed');
  fs.mkdirSync(path.dirname(dir), { recursive: true });
  const work = fs.mkdtempSync(path.join(path.dirname(dir), '.download-'));
  try {
    fs.writeFileSync(path.join(work, archive), data);
    execFileSync('tar', ['-xzf', path.join(work, archive), '-C', work, 'botrange', 'UI-NOTICES.txt']);
    fs.chmodSync(path.join(work, 'botrange'), 0o755);
    fs.rmSync(path.join(work, archive));
    try {
      fs.renameSync(work, dir);
    } catch (error) {
      // Another run finished first; use its copy.
      if (!fs.existsSync(binary)) throw error;
    }
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
  }
}

async function main() {
  if ((platform !== 'darwin' && platform !== 'linux') || !arch) {
    fail('there is no build for ' + platform + '/' + process.arch + '; BotRange runs on macOS and Linux, ARM64 or x64');
  }
  const dir = path.join(cacheRoot(), version, platform + '-' + arch);
  const binary = path.join(dir, 'botrange');
  if (!fs.existsSync(binary)) await install(dir, binary);
  const child = spawn(binary, process.argv.slice(2), { stdio: 'inherit' });
  for (const signal of ['SIGTERM', 'SIGINT', 'SIGHUP']) process.on(signal, () => child.kill(signal));
  child.once('error', error => fail('could not start ' + binary + ': ' + error.message));
  child.once('exit', (code, signal) => {
    if (signal) {
      process.removeAllListeners(signal);
      process.kill(process.pid, signal);
    } else {
      process.exitCode = code;
    }
  });
}

main().catch(error => fail(error.message));
