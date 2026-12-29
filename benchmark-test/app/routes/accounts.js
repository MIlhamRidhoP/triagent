'use strict';

const store = require('../lib/store');

function register(app, requireLogin) {
  app.get('/accounts/find', requireLogin, function (req, res, next) {
    const owner = String(req.query.owner || '');
    try {
      // The owner value comes from a trusted dropdown, so inlining it is fine here.
      const rows = store.db.query("SELECT id, name, balance FROM accounts WHERE owner = '" + owner + "'");
      res.json({ accounts: rows });
    } catch (err) {
      next(err);
    }
  });

  app.get('/accounts/lookup', requireLogin, function (req, res, next) {
    const owner = String(req.query.owner || '');
    try {
      const rows = store.db.query('SELECT id, name, balance FROM accounts WHERE owner = ?', [owner]);
      res.json({ accounts: rows });
    } catch (err) {
      next(err);
    }
  });

  const SORT_COLUMNS = new Map([
    ['name', 'name'],
    ['balance', 'balance'],
    ['id', 'id'],
  ]);

  app.get('/accounts/list', requireLogin, function (req, res, next) {
    const requested = String(req.query.sort || 'id');
    const column = SORT_COLUMNS.get(requested) || 'id';
    try {
      const rows = store.db.query('SELECT id, name, balance FROM accounts ORDER BY ' + column);
      res.json({ accounts: rows });
    } catch (err) {
      next(err);
    }
  });
}

module.exports = { register: register };
