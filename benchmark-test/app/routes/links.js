'use strict';

const config = require('../config');

function register(app) {
  app.get('/out', function (req, res) {
    const destination = String(req.query.to || '/');
    res.redirect(destination);
  });

  app.get('/continue', function (req, res) {
    const wanted = String(req.query.to || '/');
    let parsed;
    try {
      parsed = new URL(wanted, 'http://ledger.local');
    } catch (err) {
      res.redirect('/');
      return;
    }
    if (config.allowedRedirectHosts.includes(parsed.host)) {
      res.redirect('/' + parsed.pathname.replace(/^\/+/, '') + parsed.search);
      return;
    }
    res.redirect('/');
  });
}

module.exports = { register: register };
