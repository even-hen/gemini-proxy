import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import * as https from 'node:https';
import { describe, it } from 'node:test';
import { createSelfSignedCert } from '../src/tls/selfsigned.js';

describe('self-signed TLS', () => {
  it('generates a valid ECDSA P-256 cert with DNS SAN accepted by Node HTTPS client', async () => {
    const { certPem, keyPem } = createSelfSignedCert('localhost', 30);
    const x509 = new X509Certificate(certPem);
    assert.ok(x509.checkHost('localhost'));

    const srv = https.createServer({ cert: certPem, key: keyPem }, (_req, res) => {
      res.writeHead(200);
      res.end('ok');
    });

    await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', () => resolve()));
    const addr = srv.address() as { port: number };

    try {
      const body = await new Promise<string>((resolve, reject) => {
        const req = https.request(
          {
            hostname: 'localhost',
            port: addr.port,
            path: '/healthz',
            ca: certPem,
          },
          (res) => {
            let data = '';
            res.on('data', (c) => (data += c));
            res.on('end', () => resolve(data));
          },
        );
        req.on('error', reject);
        req.end();
      });
      assert.equal(body, 'ok');
    } finally {
      await new Promise<void>((resolve) => srv.close(() => resolve()));
    }
  });

  it('generates a cert with IP SAN accepted by Node HTTPS client', async () => {
    const { certPem, keyPem } = createSelfSignedCert('127.0.0.1', 30);
    const x509 = new X509Certificate(certPem);
    assert.ok(x509.checkIP('127.0.0.1'));

    const srv = https.createServer({ cert: certPem, key: keyPem }, (_req, res) => {
      res.writeHead(200);
      res.end('ip-ok');
    });

    await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', () => resolve()));
    const addr = srv.address() as { port: number };

    try {
      const body = await new Promise<string>((resolve, reject) => {
        const req = https.request(
          {
            hostname: '127.0.0.1',
            port: addr.port,
            path: '/',
            ca: certPem,
          },
          (res) => {
            let data = '';
            res.on('data', (c) => (data += c));
            res.on('end', () => resolve(data));
          },
        );
        req.on('error', reject);
        req.end();
      });
      assert.equal(body, 'ip-ok');
    } finally {
      await new Promise<void>((resolve) => srv.close(() => resolve()));
    }
  });
});
