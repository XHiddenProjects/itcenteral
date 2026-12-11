'use strict';
/* ITCenteral desktop shell: starts the bundled backend on localhost, shows the UI, and self-updates from GitHub Releases. */
const { app, BrowserWindow, shell, dialog, ipcMain } = require('electron');
const path = require('path');
const fs = require('fs');
const net = require('net');
const http = require('http');
const crypto = require('crypto');
const { spawn } = require('child_process');

let backend = null;
let win = null;
let origin = '';
const setupToken = crypto.randomBytes(18).toString('base64url');

/* `ITCenteral --reset-data` deletes every bit of saved data (database, keys, certificates, backups, settings) after one confirmation, so
   the next start is a fresh install. It is the way to start from scratch on macOS and Linux AppImage, which have no uninstaller. */
const RESET = process.argv.includes('--reset-data');
if (RESET) {
  app.whenReady().then(() => {
    const dir = app.getPath('userData');
    const r = dialog.showMessageBoxSync({ type: 'warning', buttons: ['Cancel', 'Delete everything'], defaultId: 0, cancelId: 0, message: 'Delete ALL ITCenteral data?',
      detail: `This permanently removes the database, users, saved credentials, encryption keys, certificates, backups and settings in:\n${dir}\n\nThe next start begins from scratch. This cannot be undone.` });
    if (r === 1) { try { fs.rmSync(dir, { recursive: true, force: true }); } catch (e) { dialog.showErrorBox('ITCenteral', 'Could not delete everything: ' + e.message); } }
    app.exit(0);
  });
} else
if (!app.requestSingleInstanceLock()) { app.quit(); }
app.on('second-instance', () => { if (win) { if (win.isMinimized()) win.restore(); win.focus(); } });

function freePort(preferred) {
  return new Promise((resolve, reject) => {
    const tryPort = p => {
      const s = net.createServer();
      s.once('error', () => (p ? tryPort(0) : reject(new Error('no free port'))));
      s.listen(p, '127.0.0.1', () => { const got = s.address().port; s.close(() => resolve(got)); });
    };
    tryPort(preferred);
  });
}

function backendCommand() {
  const exe = process.platform === 'win32' ? 'itcenteral-server.exe' : 'itcenteral-server';
  if (app.isPackaged) return { cmd: path.join(process.resourcesPath, 'backend', exe), args: [] };
  const dev = path.join(__dirname, '..', 'build', 'backend', 'itcenteral-server', exe);
  if (fs.existsSync(dev)) return { cmd: dev, args: [] };
  return { cmd: process.env.ITCENTERAL_PYTHON || (process.platform === 'win32' ? 'python' : 'python3'), args: [path.join(__dirname, '..', 'backend', 'run.py')] };
}

function waitForBackend(port, timeoutMs = 90000) {
  const t0 = Date.now();
  return new Promise((resolve, reject) => {
    const poll = () => {
      if (target.tls) {   // HTTPS: only check that the port accepts connections (no certificate is trusted or bypassed here)
        const sock = net.connect({ host: target.host, port, timeout: 1500 }, () => { sock.destroy(); resolve(); });
        sock.on('error', retry).on('timeout', () => { sock.destroy(); retry(); });
        return;
      }
      http.get({ host: target.host, port, path: '/api/setup/status', timeout: 1500 }, res => { res.resume(); res.statusCode === 200 ? resolve() : retry(); })
        .on('error', retry).on('timeout', function () { this.destroy(); });
    };
    const retry = () => (Date.now() - t0 > timeoutMs ? reject(new Error('Backend did not start')) : setTimeout(poll, 400));
    poll();
  });
}

/* Host and port are chosen in Settings > Server and stored in <data>/config.json. The shell must not force them through
   environment variables (that would lock the settings page), so it only reads the file to know where to connect. */
function savedConfig(dataDir) {
  try { const c = JSON.parse(fs.readFileSync(path.join(dataDir, 'config.json'), 'utf8')); return c && typeof c === 'object' ? c : {}; } catch (e) { return {}; }
}
const connectHost = h => (!h || ['0.0.0.0', '::', '*', 'localhost'].includes(h) ? '127.0.0.1' : h);
let target = { host: '127.0.0.1', port: 8787, tls: false };

async function startBackend() {
  const dataDir = path.join(app.getPath('userData'), 'data');
  fs.mkdirSync(dataDir, { recursive: true });
  const cfg = savedConfig(dataDir), env = { ...process.env, ITCENTERAL_DATA: dataDir, ITCENTERAL_SETUP_TOKEN: setupToken };
  let port = Number.isInteger(cfg.port) && cfg.port > 0 ? cfg.port : 8787;
  if (!(Number.isInteger(cfg.port) && cfg.port > 0)) {
    const free = await freePort(8787);
    if (free !== 8787) { port = free; env.ITCENTERAL_PORT = String(free); }   // default port is busy: use another one for this session
  }
  target = { host: connectHost(cfg.host), port, tls: !!(cfg.tls_cert && cfg.tls_key) };
  const { cmd, args } = backendCommand();
  backend = spawn(cmd, args, {
    env,
    stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true,
  });
  const logFile = fs.createWriteStream(path.join(dataDir, 'server.log'), { flags: 'a' });
  backend.stdout.pipe(logFile); backend.stderr.pipe(logFile);
  backend.on('exit', code => { backend = null; if (!app.isQuitting) { dialog.showErrorBox('ITCenteral', `The background service stopped (code ${code}). See server.log in ${dataDir}.`); app.quit(); } });
  await waitForBackend(port);
  return port;
}

function createWindow(port) {
  origin = `${target.tls ? 'https' : 'http'}://${target.host.includes(':') ? '[' + target.host + ']' : target.host}:${port}`;
  win = new BrowserWindow({
    width: 1440, height: 900, minWidth: 1000, minHeight: 640, backgroundColor: '#0f1b2d', title: 'ITCenteral', autoHideMenuBar: true,
    icon: path.join(__dirname, 'build', 'icon.png'),
    webPreferences: { preload: path.join(__dirname, 'preload.js'), contextIsolation: true, nodeIntegration: false, sandbox: true, additionalArguments: ['--od-setup-token=' + setupToken] },
  });
  win.webContents.setWindowOpenHandler(({ url }) => { if (/^https:\/\//.test(url)) shell.openExternal(url); return { action: 'deny' }; });
  win.webContents.on('will-navigate', (e, url) => { if (!url.startsWith(origin)) { e.preventDefault(); if (/^https:\/\//.test(url)) shell.openExternal(url); } });
  win.webContents.session.setPermissionRequestHandler((_wc, _perm, cb) => cb(false));
  win.loadURL(origin);
  win.on('closed', () => { win = null; });
}

function setupAutoUpdate() {
  if (!app.isPackaged) return;
  const { autoUpdater } = require('electron-updater');
  autoUpdater.autoDownload = true;
  autoUpdater.on('update-downloaded', info => {
    dialog.showMessageBox(win, { type: 'info', buttons: ['Restart now', 'Later'], defaultId: 0, message: `ITCenteral ${info.version} is ready to install`, detail: 'Restart to finish updating. Your data is kept.' })
      .then(r => { if (r.response === 0) { app.isQuitting = true; autoUpdater.quitAndInstall(); } });
  });
  autoUpdater.on('error', e => console.error('auto-update:', e && e.message));
  const check = () => autoUpdater.checkForUpdates().catch(() => {});
  check(); setInterval(check, 6 * 60 * 60 * 1000);
}

if (!RESET) app.whenReady().then(async () => {
  try { createWindow(await startBackend()); setupAutoUpdate(); }
  catch (e) { dialog.showErrorBox('ITCenteral failed to start', String(e.message || e)); app.quit(); }
});
// The settings page asks the shell to restart itself so new host/port/TLS values take effect.
ipcMain.handle('itcenteral:restart', () => { app.isQuitting = true; app.relaunch(); app.quit(); });
app.on('before-quit', () => { app.isQuitting = true; if (backend) { backend.kill(); } });
app.on('window-all-closed', () => app.quit());
