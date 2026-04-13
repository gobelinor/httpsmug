# Smuggler2020

Automated HTTP Request Smuggling vulnerability scanner.

Based on the work of [PortSwigger](https://portswigger.net/web-security/request-smuggling) and [James Kettle](https://twitter.com/jameskettle) (HTTP/1.1 Must Die, 2025).

## Detections

| Type | Flag | Mechanism |
|------|------|-----------|
| CL.TE | `--clte` | Frontend uses Content-Length, backend uses Transfer-Encoding |
| TE.CL | `--tecl` | Frontend uses Transfer-Encoding, backend uses Content-Length |
| CL.0 | `--CL0` | Frontend uses Content-Length, backend ignores body |
| 0.CL | `--_0CL` | Frontend ignores Content-Length, backend reads it |
| Expect | `--expect` | Frontend drops body on `Expect: 100-continue` (CVE-2025-32094) |
| TE.0 | `--te0` | Frontend processes TE, backend ignores body entirely |

Each detection iterates over multiple header obfuscation variants (TE, CL, or Expect header mutations). By default 11 TE and 9 CL mutations are tested. Use `--exhaustive` for the extended set (37 TE, 21 CL) which adds defparam-style mutations: underscore/space in header name, comma-separated values, quoted values, control characters, accented chars, etc.

TRACE method is also checked.

## Installation
```bash
pip install requests tqdm
```

## Usage

### Scan
```bash
# All detections
python smuggler2020.py -u example.com --all

# Specific detection
python smuggler2020.py -u example.com --clte
python smuggler2020.py -u example.com --expect
python smuggler2020.py -u example.com --te0

# With endpoint (required for CL.0 and 0.CL)
python smuggler2020.py -u example.com/resources/images/blog.svg --CL0

# Batch scan from file
python smuggler2020.py -l hosts.txt --all
```

### Timing-dependent desyncs
Some vulnerabilities (0.CL, CL.0) require multiple attempts due to backend connection pooling timing.
```bash
# Repeat each test 50 times
python smuggler2020.py -u target.com --_0CL --spam 50
python smuggler2020.py -u target.com --all --spam 30
```

### Lab validation
Test against PortSwigger labs or Docker test labs.
```bash
# List available lab types
python smuggler2020.py --testlab list

# Validate against a PortSwigger lab
python smuggler2020.py --testlab clte -u https://LABID.web-security-academy.net

# Validate against Docker lab (plain HTTP)
python smuggler2020.py --testlab te0 --http --port 9004 -u localhost
```

### Extended mutations
```bash
# Extended TE/CL header mutation set (37 TE + 21 CL variations)
python smuggler2020.py -u target.com --all --exhaustive

# Chunk extension variations (exotic terminal chunks: 0;ext, 0 , 00, etc.)
python smuggler2020.py -u target.com --all --chunk-ext

# Both
python smuggler2020.py -u target.com --all --exhaustive --chunk-ext
```

### Options
```bash
-u, --url         Target host (with optional /endpoint)
-l, --list        File with hosts to scan (one per line)
-A, --user-agent  Custom User-Agent
--method          HTTP method (default: POST)
--all-methods     Test with all HTTP methods (POST, GET, OPTIONS, PUT, DELETE, PATCH)
--silent          Silent mode (only show findings and status)
--http            Use plain HTTP instead of HTTPS
--port N          Custom port (default: 443 HTTPS, 80 HTTP)
--spam N          Repeat each test N times per variation
--timeout N       Socket timeout in seconds (default: 5)
--header 'N: V'   Add custom header to all requests (repeatable)
--exhaustive      Extended TE/CL header mutation set
--chunk-ext       Chunk extension variations on terminal chunks
--testlab TYPE    Lab validation mode
--all             Run all detections
```

## Docker test labs

Reproducible test environments in `tests/`.

```bash
cd tests/
docker compose up -d --build
python run_tests.py              # run all tests
python run_tests.py clte te0     # run specific tests
docker compose down
```

| Lab | Port | Proxy | Backend | Type |
|-----|------|-------|---------|------|
| Lab | Port | Proxy mode | Backend mode |
|-----|------|------------|--------------|
| CL.TE | 9001 | cl | te |
| TE.CL | 9002 | te | cl |
| Expect | 9003 | expect | cl |
| TE.0 | 9004 | te_dechunk | none |
| Chunk-ext | 9005 | cl | te_strict |

## Logs

Results saved to `logs/smuggler2000_YYYY-MM-DD.log`. By default all tests are logged. In `--silent` mode only findings and status are recorded.

## Warning

This tool is intended for authorized security testing only. Unauthorized use on systems without permission is illegal.
