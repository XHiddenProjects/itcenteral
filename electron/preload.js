'use strict';
const { contextBridge, ipcRenderer } = require('electron');
const arg = process.argv.find(a => a.startsWith('--od-setup-token='));
contextBridge.exposeInMainWorld('itcenteralDesktop', {
  desktop: true,
  restart: () => ipcRenderer.invoke('itcenteral:restart'),
  setupToken: arg ? arg.slice('--od-setup-token='.length) : null,
});
