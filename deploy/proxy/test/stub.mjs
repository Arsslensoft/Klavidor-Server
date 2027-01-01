// A stand-in for Klavidor's WebSocket route, for testing proxies: it answers an upgrade on
// /kem/v1/live with one text frame, "sync now", and the plain GET /alive with 200. The frame says
// something else when the proxy sent no X-Forwarded-For or passed on the client's made-up one
// (client.mjs). Node only, no packages.
import { createServer } from 'node:http';
import { createHash } from 'node:crypto';

const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const server = createServer((req, res) => {
  if (req.url === '/alive') {
    res.writeHead(200);
    res.end('ok');
    return;
  }
  res.writeHead(404);
  res.end();
});
server.on('upgrade', (req, socket) => {
  if (req.url !== '/kem/v1/live') {
    socket.destroy();
    return;
  }
  const accept = createHash('sha1')
    .update(req.headers['sec-websocket-key'] + GUID)
    .digest('base64');
  socket.write(
    [
      'HTTP/1.1 101 Switching Protocols',
      'Upgrade: websocket',
      'Connection: Upgrade',
      `Sec-WebSocket-Accept: ${accept}`,
      '',
      '',
    ].join('\r\n'),
  );
  const forwarded = req.headers['x-forwarded-for'] ?? '';
  const honest = forwarded !== '' && !forwarded.includes('203.0.113.9');
  // One short frame: the length must stay under 126 bytes.
  const payload = Buffer.from(honest ? 'sync now' : `X-Forwarded-For was "${forwarded}"`.slice(0, 120));
  socket.write(Buffer.concat([Buffer.from([0x81, payload.length]), payload]));
  socket.on('error', () => {});
});
server.listen(8080, '0.0.0.0', () => console.log('stub listening on 8080'));
