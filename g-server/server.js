// server.js
const express = require('express');
const Gun = require('gun');
const WebSocket = require('ws');

const app = express();
const port = 8765;

app.use(Gun.serve);

const server = app.listen(port, () => {
    console.log(`Gun.js relay running on http://localhost:${port}/gun`);
});

const gun = Gun({ web: server, ws: new WebSocket.Server({ server: server }) });