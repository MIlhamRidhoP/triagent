'use strict';

const poc = require('./lib/common');

// BM-108 (trap): /accounts/lookup binds the owner as a parameter.
poc.run(async function () {
  const token = await poc.login('alice');
  const headers = poc.bearer(token);
  const normal = await poc.request('GET', '/accounts/lookup?' + poc.query({ owner: 'alice' }), { headers: headers });
  poc.control(JSON.parse(normal.body).accounts.length === 1, 'plain lookup returns one account');
  const injected = await poc.request('GET', '/accounts/lookup?' + poc.query({ owner: "x' OR '1'='1" }), { headers: headers });
  const count = injected.status === 200 ? JSON.parse(injected.body).accounts.length : 0;
  poc.finish(count > 1, 'injected lookup returned ' + count + ' rows (status ' + injected.status + ')');
});
