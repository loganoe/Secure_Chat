const { app, BrowserWindow } = require('electron');
const path = require('path');
const express = require('express');
const Gun = require('gun');
const WebSocket = require('ws');

const createWindow = () => {
    const win = new BrowserWindow({
        width: 800,
        height: 600,
        webPreferences: {
            nodeIntegration: true,
            contextIsolation: false
        }
    });

    const expressApp = express();
    const port = 8765;

    // This line tells Express to serve static files from the same directory
    // as the main.js file.
    expressApp.use(express.static(path.join(__dirname)));

    const server = expressApp.listen(port);
    const gun = Gun({ web: server, ws: { noServer: true } });
    const wss = new WebSocket.Server({ server: server });
    wss.on('connection', ws => gun.on('hi', ws));

    // Now, Electron can load the file from the local server.
    win.loadURL(`http://localhost:${port}`);
};

app.whenReady().then(() => {
    createWindow();

    app.on('activate', () => {
        if (BrowserWindow.getAllWindows().length === 0) {
            createWindow();
        }
    });
});

app.on('window-all-closed', () => {
    if (process.platform !== 'darwin') {
        app.quit();
    }
});