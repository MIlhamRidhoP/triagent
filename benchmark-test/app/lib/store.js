'use strict';

const crypto = require('crypto');
const minisql = require('./minisql');

function hashPassword(plain) {
  return crypto.createHash('sha256').update('ledger:' + plain).digest('hex');
}

const users = [
  { id: 1, name: 'alice', role: 'user', email: 'alice@example.test' },
  { id: 2, name: 'bob', role: 'user', email: 'bob@example.test' },
  { id: 3, name: 'admin', role: 'admin', email: 'admin@example.test' },
];

const passwords = new Map([
  [1, hashPassword('alice-pw')],
  [2, hashPassword('bob-pw')],
  [3, hashPassword('admin-pw')],
]);

const accounts = [
  { id: 1, owner: 'alice', name: 'Checking', balance: 1200 },
  { id: 2, owner: 'bob', name: 'Savings', balance: 8400 },
  { id: 3, owner: 'admin', name: 'Reserve', balance: 50000 },
];

const entries = [
  { id: 1, ownerId: 1, title: 'Coffee', body: 'Morning refuel at the corner shop.' },
];

const sessions = new Map();

const db = new minisql.Database();
db.createTable('accounts', accounts);

function login(name, plain) {
  const user = users.find(function (candidate) {
    return candidate.name === name;
  });
  if (!user || passwords.get(user.id) !== hashPassword(plain)) {
    return null;
  }
  const token = crypto.randomBytes(16).toString('hex');
  sessions.set(token, user);
  return token;
}

module.exports = {
  users: users,
  accounts: accounts,
  entries: entries,
  sessions: sessions,
  db: db,
  login: login,
};
