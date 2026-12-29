'use strict';

const poc = require('./lib/common');

// BM-112 (trap): /accounts/list maps the sort key through an allowlist before the query.
poc.run(async function () {
  const token = await poc.login('alice');
  const headers = poc.bearer(token);
  const byId = await poc.request('GET', '/accounts/list?' + poc.query({ sort: 'id' }), { headers: headers });
  poc.control(JSON.parse(byId.body).accounts.length === 3, 'listing returns all accounts');
  const injected = await poc.request('GET', '/accounts/list?' + poc.query({ sort: 'balance); DROP TABLE accounts --' }), { headers: headers });
  const rows = injected.status === 200 ? JSON.parse(injected.body).accounts : null;
  const changed = rows === null || rows.length !== 3;
  poc.finish(changed, 'status ' + injected.status + ', rows ' + (rows ? rows.length : 'error') + ' (injection ' + (changed ? 'took effect' : 'ignored') + ')');
});
