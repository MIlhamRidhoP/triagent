'use strict';

const poc = require('./lib/common');

// BM-107 (trap): /labels escapes the name through html.escape.
poc.run(async function () {
  const payload = '<script>alert(5171)</script>';
  const res = await poc.request('GET', '/labels?' + poc.query({ name: payload }));
  poc.control(res.status === 200, 'the label renders');
  poc.finish(res.body.includes(payload), 'raw payload ' + (res.body.includes(payload) ? 'reflected' : 'escaped, not reproduced'));
});
