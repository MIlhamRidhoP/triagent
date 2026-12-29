'use strict';

// Generic attack-plan runner. It performs the plain HTTP requests in a concrete plan against the
// benchmark app inside the isolated sandbox and prints a response transcript. It runs no code from
// the plan: every step is a request. {{TOKEN:<user>}} placeholders are resolved here by logging in.
// The last stdout line is JSON: {"steps": [{role, status, headers:{location}, body}]}.

const http = require('http');

const BASE = process.env.TARGET_URL || 'http://app:3000';
const MAX_BODY = 20000;
const tokens = {};

function rawRequest(method, target, options) {
  const opts = options || {};
  return new Promise(function (resolve, reject) {
    const url = new URL(target, BASE);
    let body = null;
    if (opts.body !== undefined && opts.body !== null) {
      body = typeof opts.body === 'string' ? opts.body : JSON.stringify(opts.body);
    }
    const headers = Object.assign({}, opts.headers || {});
    if (body !== null) {
      headers['content-type'] = headers['content-type'] || 'application/json';
      headers['content-length'] = Buffer.byteLength(body);
    }
    const req = http.request(
      {
        method: method,
        hostname: url.hostname,
        port: url.port,
        path: url.pathname + url.search,
        headers: headers,
        timeout: 10000,
      },
      function (res) {
        let text = '';
        res.setEncoding('utf8');
        res.on('data', function (chunk) {
          if (text.length < MAX_BODY) {
            text += chunk;
          }
        });
        res.on('end', function () {
          resolve({ status: res.statusCode, headers: res.headers, body: text.slice(0, MAX_BODY) });
        });
      },
    );
    req.on('timeout', function () {
      req.destroy(new Error('request timed out'));
    });
    req.on('error', reject);
    if (body !== null) {
      req.write(body);
    }
    req.end();
  });
}

async function tokenFor(user) {
  if (!tokens[user]) {
    const res = await rawRequest('POST', '/login', { body: { username: user, password: user + '-pw' } });
    if (res.status !== 200) {
      throw new Error('login failed for ' + user);
    }
    tokens[user] = JSON.parse(res.body).token;
  }
  return tokens[user];
}

const TOKEN_RE = /\{\{TOKEN:([a-z][a-z0-9_-]{0,30})\}\}/g;

async function resolveTokens(value) {
  if (typeof value === 'string') {
    const users = [];
    let m;
    while ((m = TOKEN_RE.exec(value)) !== null) {
      users.push(m[1]);
    }
    let out = value;
    for (const user of users) {
      const token = await tokenFor(user);
      out = out.split('{{TOKEN:' + user + '}}').join(token);
    }
    return out;
  }
  if (Array.isArray(value)) {
    const arr = [];
    for (const v of value) {
      arr.push(await resolveTokens(v));
    }
    return arr;
  }
  if (value && typeof value === 'object') {
    const obj = {};
    for (const key of Object.keys(value)) {
      obj[key] = await resolveTokens(value[key]);
    }
    return obj;
  }
  return value;
}

function queryString(query) {
  return new URLSearchParams(query || {}).toString();
}

async function main() {
  const planPath = process.argv[2];
  const plan = JSON.parse(require('fs').readFileSync(planPath, 'utf8'));
  const out = [];
  for (const step of plan.steps) {
    const resolved = await resolveTokens(step);
    const qs = queryString(resolved.query);
    const target = resolved.path + (qs ? (resolved.path.includes('?') ? '&' : '?') + qs : '');
    const res = await rawRequest(resolved.method, target, { headers: resolved.headers, body: resolved.body });
    out.push({
      role: step.role,
      status: res.status,
      headers: { location: res.headers.location || '' },
      body: res.body,
    });
  }
  process.stdout.write(JSON.stringify({ steps: out }) + '\n');
}

main().catch(function (err) {
  process.stderr.write(String((err && err.stack) || err) + '\n');
  process.exit(2);
});
