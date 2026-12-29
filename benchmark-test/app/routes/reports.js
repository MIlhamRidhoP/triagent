'use strict';

const html = require('../lib/html');

function register(app) {
  app.get('/reports', function (req, res) {
    const title = String(req.query.title || 'Monthly');
    // SECURITY: the title is written into the page without escaping (reflected XSS).
    res.type('html').send('<h1>' + title + ' report</h1><p>Generated.</p>');
  });

  app.get('/labels', function (req, res) {
    const name = String(req.query.name || 'untitled');
    // DANGER: this label is attacker controlled and must be treated as hostile.
    res.type('html').send('<span class="label">' + html.escape(name) + '</span>');
  });
}

module.exports = { register: register };
