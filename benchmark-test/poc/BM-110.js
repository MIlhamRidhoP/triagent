'use strict';

const poc = require('./lib/common');

// BM-110 (trap): /export/plain uses execFile with an argument array, so no shell parses the text.
poc.run(async function () {
  const normal = await poc.request('GET', '/export/plain?' + poc.query({ fmt: 'csv' }));
  poc.control(normal.body.trim() === 'csv', 'plain format echoes back');
  const res = await poc.request('GET', '/export/plain?' + poc.query({ fmt: 'csv;echo $((6*7))QQ' }));
  poc.finish(res.body.includes('42QQ'), 'output ' + JSON.stringify(res.body.slice(0, 80)));
});
