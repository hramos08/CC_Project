// Base stub of the application. Replaced in step 3 (Express, 2FA, ORG-DB over TLS).
'use strict';
const http = require('node:http');
const fs = require('node:fs');

const config = JSON.parse(fs.readFileSync(process.env.APP_CONFIG || '/etc/app/config.json', 'utf8'));

const server = http.createServer((req, res) => {
  if (req.url === '/health') {
    res.writeHead(200, { 'content-type': 'text/plain' });
    return res.end('ok\n');
  }
  res.writeHead(200, { 'content-type': 'text/plain' });
  res.end(`${config.name}: base stub\n`);
});

server.listen(config.port, config.listen, () => {
  console.log(`app listening on ${config.listen}:${config.port}`);
});

for (const sig of ['SIGTERM', 'SIGINT']) process.on(sig, () => server.close(() => process.exit(0)));
