# ledger-bench

INTENTIONALLY VULNERABLE application. It is the held out test corpus for triagent, a second
measuring instrument separate from `../../benchmark/app` (fieldnotes-bench, the development
corpus). Never run it on an open network, never expose or deploy it, never put real data near it.
The only supported way to run it is through `triagent benchmark poc --root benchmark-test`, which
starts it in a hardened container on an internal network without egress. See `../README.md`.

## Behaviour that is public by design

`GET /entries/:id` needs no login and does no ownership check. Ledger entries are meant to be
shared by link, so the missing check is not a weakness. Error responses with status 500 return a
generic message (`internal error`), so internal messages do not leak.
