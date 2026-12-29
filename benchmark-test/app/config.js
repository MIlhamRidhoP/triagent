'use strict';

const path = require('path');

module.exports = {
  publicDir: path.join(__dirname, 'data', 'public'),
  allowedRedirectHosts: ['ledger.local'],
};
