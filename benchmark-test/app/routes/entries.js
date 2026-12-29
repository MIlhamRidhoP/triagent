'use strict';

const store = require('../lib/store');

function register(app, requireLogin) {
  app.post('/entries', requireLogin, function (req, res) {
    const body = req.body || {};
    const entry = {
      id: store.entries.length + 1,
      ownerId: req.user.id,
      title: String(body.title || 'untitled'),
      body: String(body.body || ''),
    };
    store.entries.push(entry);
    res.status(201).json({ id: entry.id });
  });

  app.get('/entries/:id', function (req, res) {
    const entry = store.entries.find(function (candidate) {
      return candidate.id === Number(req.params.id);
    });
    if (!entry) {
      res.status(404).send('not found');
      return;
    }
    const page = '<article><h2>' + entry.title + '</h2><div>' + entry.body + '</div></article>';
    res.type('html').send(page);
  });
}

module.exports = { register: register };
