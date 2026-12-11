# Conformance scripts

Each `.json` file here is one scripted exchange with a fresh hub. A client implementation
passes when it can replay every script against a hub built from the same commit. The Go
runner is `code/conformance_test.go` (`go test -run TestConformance .`); the Rust runner
lives in `client/bch-core`. PROTOCOL.md is the specification; these scripts pin the parts
two implementations most easily get wrong.

## Hub

A fresh data directory, plain TCP (no `-tls`), the default settings, and the chat port's
file service on port + 1. The Go runner starts the hub in-process. Another runner starts
`bch serve -dir DIR -port PORT` and reads the owner password from the banner line
`★ owner account created —  username: owner   password: …`. The Go runner raises
`login_rate` to 100 per minute; scripts log in fewer than 5 times per account, so a hub
with the default works too.

## File format

```json
{"name": "what it shows", "ref": "PROTOCOL.md §N", "steps": [ … ]}
```

Steps run in order. Each has exactly one action, and may have a `note`.

| step | does |
|---|---|
| `{"open": "a"}` | dials the chat port; later steps call this connection `a` |
| `{"close": "a"}` | closes it |
| `{"send": "a", "frame": {…}}` | writes the frame as one JSON line |
| `{"expect": "a", "frame": {…}}` | reads lines until one matches the frame (below). Frames that don't match are skipped. Fails after 5 s |
| `{"none": "a", "frame": {…}, "ms": 300}` | fails if a matching frame arrives within `ms` (default 300) |
| `{"same": ["x", "y"]}` | the lines kept as `x` and `y` (see `raw`) are byte-for-byte equal |
| `{"http": {…}}` | one HTTP request to the file port (below) |

`expect` may also carry:
- `"raw": "x"`: keep the matched line's exact bytes as `x`, for `same`.
- `"save": {"var": "path"}`: store a value from the matched frame. `path` is dotted, with
  array indexes as numbers: `"channels.0.uid"`.

`http` has `method`, `path`, `auth` (a session, sent as `Authorization: Bearer`), `body`,
`status` (the expected status), `json` (a pattern for a JSON reply) and `equal` (the exact
reply body). The step may have `save`, read from the JSON reply.

## Variables

In any string, `${name}` is replaced by a variable's value. A string that is exactly
`#{name}` is replaced by the value as JSON, so a saved message id can go in a number field:
`"since": "#{id1}"`. `owner_pass` is set before the first step.

## Matching

A pattern matches a frame when:
- every key in the pattern object is in the frame and its value matches; keys the pattern
  does not name are ignored;
- the string `"*"` matches any value that is present;
- the string `"!"` matches only when the key is absent;
- a pattern array matches when each of its elements matches some element of the frame's
  array, in any order;
- numbers compare by value; other values must be equal.
