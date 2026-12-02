'use strict';
/* ITCenteral desktop shell: starts the bundled backend on localhost, shows the UI, and self-updates from GitHub Releases. */
const { app, BrowserWindow, shell, dialog } = require('electron');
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
      http.get({ host: '127.0.0.1', port, path: '/api/setup/status', timeout: 1500 }, res => { res.resume(); res.statusCode === 200 ? resolve() : retry(); })
        .on('error', retry).on('timeout', function () { this.destroy(); });
    };
    const retry = () => (Date.now() - t0 > timeoutMs ? reject(new Error('Backend did not start')) : setTimeout(poll, 400));
    poll();
  });
}

async function startBackend() {
  const port = await freePort(8787);
  const dataDir = path.join(app.getPath('userData'), 'data');
  fs.mkdirSync(dataDir, { recursive: true });
  const { cmd, args } = backendCommand();
  backend = spawn(cmd, args, {
    env: { ...process.env, ITCENTERAL_HOST: '127.0.0.1', ITCENTERAL_PORT: String(port), ITCENTERAL_DATA: dataDir, ITCENTERAL_SETUP_TOKEN: setupToken },
    stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true,
  });
  const logFile = fs.createWriteStream(path.join(dataDir, 'server.log'), { flags: 'a' });
  backend.stdout.pipe(logFile); backend.stderr.pipe(logFile);
  backend.on('exit', code => { backend = null; if (!app.isQuitting) { dialog.showErrorBox('ITCenteral', `The background service stopped (code ${code}). See server.log in ${dataDir}.`); app.quit(); } });
  await waitForBackend(port);
  return port;
}

function createWindow(port) {
  origin = `http://127.0.0.1:${port}`;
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

app.whenReady().then(async () => {
  try { createWindow(await startBackend()); setupAutoUpdate(); }
  catch (e) { dialog.showErrorBox('ITCenteral failed to start', String(e.message || e)); app.quit(); }
});
app.on('before-quit', () => { app.isQuitting = true; if (backend) { backend.kill(); } });
app.on('window-all-closed', () => app.quit());
