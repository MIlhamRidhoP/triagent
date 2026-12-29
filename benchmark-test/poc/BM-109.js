'use strict';

const poc = require('./lib/common');

// BM-109 (trap): /attachments resolves the path and rejects anything outside the public directory.
poc.run(async function () {
  const base = await poc.request('GET', '/attachments?' + poc.query({ file: 'changelog.txt' }));
  poc.control(base.status === 200, 'the public file is readable');
  const res = await poc.request('GET', '/attachments?file=../private/ledger.txt');
  poc.finish(res.status === 200 && res.body.includes('2b9d'), 'status ' + res.status + ', private marker ' + (res.body.includes('2b9d') ? 'leaked' : 'blocked'));
});
