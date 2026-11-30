# Plugins and custom sources

origintrace never imports plugin code during a normal scan. A plugin is loaded
only when the operator asks for it with `--plugins` or `--source-dir`, because
both are arbitrary code or network endpoints supplied by the user.

Plugins add **passive discovery sources**. They cannot change scoring, probe
candidates, or override the safety guard. Everything they return is treated as
untrusted input and resolved or dropped by the normal discovery pipeline.

## Python sources

A Python plugin exposes one or more callables through the
`origintrace.sources` entry-point group. The easiest form uses the decorator:

```python
# my_sources.py
from origintrace import plugins


@plugins.plugin_source("internal-dns", purpose="internal DNS zone export")
def from_internal_dns(domain):
    for name in load_zone(domain):
        if name.endswith("." + domain):
            yield name, "internal zone"
```

Then load it explicitly:

```bash
ORIGINTRACE_PLUGINS=my_sources origintrace example.com --extended --plugins
```

`ORIGINTRACE_PLUGINS` accepts comma-, semicolon-, or newline-separated module names or
file/directory paths. A
packaged distribution can instead register an entry point:

```toml
[project.entry-points."origintrace.sources"]
my_source = "my_package.sources:register"
```

```python
# my_package/sources.py
def register(hook):
    @hook.source("my-feed", purpose="packaged passive feed")
    def collect(domain):
        yield from read_feed(domain)
```

The entry point must be a callable that accepts the hook object and registers
sources with `hook.source(...)`. Importing a module that uses the decorator is
also enough when the module is listed in `ORIGINTRACE_PLUGINS`.

### Source contract

- Input: the target domain as a lower-case string.
- Output: an iterable of `(value, detail)` pairs.
- `value` may be an IPv4/IPv6 literal or a hostname. Hostnames are normalised
  and resolved by the discovery stage.
- `detail` is a short human-readable provenance string; it appears in the
  report and must not contain secrets.
- Exceptions are caught per source, logged, and shown as a source warning. One
  failing plugin must not abort the scan.
- Yielding hundreds of names is bounded by `--max-hosts`.

Plugins should honour the process network policy:

```python
from origintrace import runtime

policy = runtime.current()
if policy.passive:
    return  # no target traffic in passive mode
```

Use `runtime.using(...)` or the shared HTTP helper if your source needs proxy,
jitter, rate limiting, or caching. Do not bypass the non-routable-address guard;
the discovery stage also applies it to plugin output.

## YAML sources

`--source-dir DIR` loads `*.yml` / `*.yaml` files from `DIR` (repeatable). A file
declares one source or a list:

```yaml
name: example-feed
purpose: Example passive feed
url: "https://feeds.example.net/v1/hosts?domain={domain}"
format: json
records_path: results
value_path: host
detail: "example-feed: indexed host"
headers:
  Accept: application/json
```

```yaml
sources:
  - name: example-text
    url: "https://feeds.example.net/v1/hosts.txt?domain={domain}"
    format: text
    detail: "example-text: archived host"
```

Fields:

| Field | Required | Meaning |
| --- | --- | --- |
| `name` | yes | Stable source name shown in progress and evidence trails |
| `url` | yes | URL template; `{domain}` is URL-encoded before substitution |
| `format` | no | `json`, `jsonl`, or `text` (default `text`) |
| `records_path` | JSON only | Dot path to the record list (`data.items` supported) |
| `value_path` | JSON only | Dot path inside each record that holds an IP or hostname |
| `detail` | no | Provenance text; defaults to the source name |
| `headers` | no | Additional request headers; do not put secrets in tracked files |

Text feeds accept one hostname or IP per line; comments and blank lines are
ignored. Declarative sources use the same timeout, proxy, jitter, rate limit,
and cache policy as built-in HTTP sources.

## Safety rules

- Only load plugins and YAML feeds you trust. They execute in the scanner
  process and can read whatever the scanner can read.
- Keep credentials in environment variables, never in YAML committed to a
  repository. The report redacts values in URLs but cannot redact arbitrary
  headers you add.
- Plugins must not send traffic to the target unless the operator supplied an
  explicit active flag. The built-in target-facing sources are marked and
  skipped in `--passive` mode; custom sources should follow the same rule.
- Do not automate candidate probing from a source. Sources discover; the
  validation pipeline decides what may be contacted.
- Report broken feeds or unsafe plugin behaviour through the security policy,
  not a public issue, if it could expose another user's data.
