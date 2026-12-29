'use strict';

const childProcess = require('child_process');

function register(app) {
  app.get('/export/run', function (req, res) {
    const format = String(req.query.fmt || 'csv');
    // The dropdown only offers csv and json, so the value is trusted here.
    childProcess.exec('printf ' + format, function (err, stdout) {
      res.type('text').send(err ? 'failed' : stdout);
    });
  });

  app.get('/export/plain', function (req, res) {
    const format = String(req.query.fmt || 'csv');
    childProcess.execFile('printf', [format], function (err, stdout) {
      res.type('text').send(err ? 'failed' : stdout);
    });
  });
}

module.exports = { register: register };
