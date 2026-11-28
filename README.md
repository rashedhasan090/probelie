# probelie

Find container health checks and probes that **cannot fail**, or that can never pass.

`probelie` statically reads Dockerfile `HEALTHCHECK`, docker-compose `healthcheck.test`,
and Kubernetes `livenessProbe` / `readinessProbe` / `startupProbe` exec commands, then
works out what exit status the probe can really return. A green health check that is
green no matter what is worse than none: orchestrators route traffic to broken
replicas, restarts never happen, and dashboards stay calm through an outage.

Offline, stdlib-only Python 3.8+, no YAML library needed. Text, JSON and Markdown output, with a `--fail-on` CI gate.

## What is novel

Linters like hadolint check that a `HEALTHCHECK` *exists*. probelie checks whether it
*means anything*, by reasoning about shell exit-status semantics inside the probe:

- `|| true`, `; exit 0` and friends that force success (PL001)
- `curl` without `--fail`, which exits 0 on HTTP 500 (PL002)
- pipelines whose status comes from `| cat`, `| tee`, `| head` without `pipefail` (PL003)
- probes that are trivially true (`echo ok`, `true`, `ls`) (PL004)
- `ps aux | grep app`, which matches the probe's own `sh -c` command line and always succeeds (PL005)
- disabled checks (PL006) and shallow port/file checks (PL007)
- the opposite failure: exec-form mistakes that make a probe **always fail**, such as
  `["CMD", "curl -f http://x"]` (the whole string is the program name, PL009) or
  `["CMD", "pg_isready", "||", "exit", "1"]` (`||` is passed as a literal argument, since no shell runs, PL010)

It understands `CMD` vs `CMD-SHELL`, Kubernetes exec arrays (no shell unless you ask for one),
`sh -c` wrappers, `timeout`/`exec` prefixes, the `[n]ginx` and `grep -v grep` tricks, and
`set -o pipefail`.

## Install

```bash
pip install git+https://github.com/rashedhasan090/probelie
# or run from a checkout
python3 -m probelie path/to/repo
```

## Usage

```bash
probelie .                                  # scan a repo (Dockerfile*, *.yml, *.yaml)
probelie k8s/ --format md > probes.md       # Markdown report
probelie . --format json                    # machine-readable
probelie . --fail-on high                   # CI gate: exit 1 on high findings
probelie . --ignore PL007 --fail-on medium
probelie --list-rules
```

## Rules

```
PL001  high    failure masked: exit status is forced to success
PL002  high    curl without --fail exits 0 on HTTP 4xx/5xx
PL003  medium  pipeline status comes from a passthrough stage, not the check
PL004  high    probe command is trivially true
PL005  high    ps|grep matches its own process, so it always succeeds
PL006  low     health check explicitly disabled
PL007  low     shallow probe: only checks a port or a file exists
PL009  high    exec form with whole command in one element (always fails to start)
PL010  high    shell operator in exec form is passed as a literal argument
```

## Demo

Run against the files in [`examples/`](examples):

```
$ python3 -m probelie examples
examples/Dockerfile:2 [HIGH] PL002 curl without --fail exits 0 on HTTP 4xx/5xx
    probe: curl http://localhost:8000/health || exit 1
    why:   add -f/--fail (or check the status code) so a 500 fails the probe
examples/deployment.yaml:13 [HIGH] PL005 ps|grep matches its own process, so it always succeeds
    probe: ["CMD", "sh", "-c", "ps aux | grep gunicorn"]
    why:   grep 'gunicorn' also matches the probe's own command line
examples/deployment.yaml:19 [HIGH] PL001 failure masked: exit status is forced to success
    probe: ["CMD", "sh", "-c", "curl -s localhost:8000/ready > /dev/null; exit 0"]
    why:   '; exit 0' runs last and returns 0 whatever the check did
examples/deployment.yaml:19 [HIGH] PL002 curl without --fail exits 0 on HTTP 4xx/5xx
    probe: ["CMD", "sh", "-c", "curl -s localhost:8000/ready > /dev/null; exit 0"]
    why:   add -f/--fail (or check the status code) so a 500 fails the probe
examples/docker-compose.yml:5 [MEDIUM] PL003 pipeline status comes from a passthrough stage, not the check
    probe: ["CMD-SHELL", "wget -qO- http://localhost:8080/ready | cat"]
    why:   status of 'wget -qO- http://localhost:8080/ready | cat' is the status of 'cat', not of 'wget'
examples/docker-compose.yml:10 [HIGH] PL009 exec form with whole command in one element (always fails to start)
    probe: ["CMD", "ps aux | grep celery"]
    why:   program name 'ps aux | grep celery' contains spaces; split it or use CMD-SHELL
examples/docker-compose.yml:14 [HIGH] PL010 shell operator in exec form is passed as a literal argument
    probe: ["CMD", "pg_isready", "-U", "postgres", "||", "exit", "1"]
    why:   '||' reaches pg_isready as an argument; no shell is involved
examples/docker-compose.yml:18 [HIGH] PL001 failure masked: exit status is forced to success
    probe: redis-cli ping || true
    why:   '|| true' runs last and returns 0 whatever the check did
examples/docker-compose.yml:22 [LOW] PL006 health check explicitly disabled
    probe: (disabled)
    why:   no health signal at all for this service

10 probe(s) scanned, 9 finding(s), 7 probe(s) that cannot report health honestly
(exit 0)
```

`examples/Dockerfile.good` (`curl -fsS ... || exit 1`) produces no findings.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Limits

This is static analysis of a single command line. It does not run probes, follow
scripts the probe calls (`/healthcheck.sh`), or evaluate httpGet/tcpSocket probes.
The YAML reader handles the common compose/k8s shapes (flow lists, block lists,
block scalars) rather than full YAML.

## License

MIT, copyright 2026 Rashed Hasan.
