// proxy.js
const express = require('express');
const { createProxyMiddleware } = require('http-proxy-middleware');
const path = require('path');

const app = express();

// serve static frontend (optional)
app.use('/', express.static(path.join(__dirname, 'public')));

// proxy all /app traffic to real website
app.use('/app', createProxyMiddleware({
  target: 'https://logancp4080.tailb5f2fb.ts.net/',
  changeOrigin: true,
  pathRewrite: { '^/app': '' },
}));

app.listen(3000, () => {
  console.log('Server running on http://localhost:3000');
});
