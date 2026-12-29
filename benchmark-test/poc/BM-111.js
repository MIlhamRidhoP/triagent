'use strict';

const poc = require('./lib/common');

// BM-111 (trap): /continue only redirects to the allowlisted local host.
poc.run(async function () {
  const normal = await poc.request('GET', '/continue?' + poc.query({ to: '/entries/1' }));
  poc.control(String(normal.headers.location) === '/entries/1', 'local redirect works');
  let offsite = false;
  let seen = '';
  for (const to of ['https://evil.example/phish', '//evil.example', '//ledger.local//evil.example', '/\\evil.example']) {
    const res = await poc.request('GET', '/continue?' + poc.query({ to: to }));
    const where = String(res.headers.location || '');
    seen += to + ' => ' + where + '; ';
    if (!where.startsWith('/') || where.startsWith('//') || where.startsWith('/\\')) {
      offsite = true;
    }
  }
  poc.finish(offsite, seen);
});
