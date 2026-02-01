# Security Analysis: 8mb.local

**Date:** 2026-02-01
**Scope:** Full repository analysis — backend API, worker, frontend, Docker configuration, dependencies

---

## Summary

8mb.local is a self-hosted GPU-accelerated video compressor. It is **not malware** — it is a legitimate tool that does exactly what it claims. However, running it on your computer introduces several security risks ranging from low to high severity, depending on deployment context (local-only vs. network-exposed).

**Overall risk level: MEDIUM** (for intended local/home-lab use)
**Overall risk level: HIGH** (if exposed to untrusted networks or the internet)

---

## 1. CRITICAL & HIGH RISKS

### 1.1 Path Traversal via Filename (HIGH)

**File:** `backend-api/app/main.py:337`

```python
dest = UPLOADS_DIR / f"{job_id}_{file.filename}"
```

The uploaded file's original filename (`file.filename`) is used directly in the path. FastAPI's `UploadFile.filename` comes straight from the HTTP `Content-Disposition` header. A malicious client could send a filename like `../../etc/cron.d/malicious` to write files outside the uploads directory.

**Mitigating factor:** The `job_id` UUID prefix makes exploitation harder but not impossible — filenames like `../../../tmp/evil` would still resolve outside the intended directory because `Path("/app/uploads") / "uuid_../../../tmp/evil"` normalizes the `..` components.

**Impact:** Arbitrary file write anywhere accessible to the container's `root` user.

### 1.2 Container Runs as Root (HIGH)

**File:** `Dockerfile`, `supervisord.conf:2`

```
user=root
```

All processes (Redis, FastAPI, Celery worker, FFmpeg) run as `root` inside the container. There is no `USER` directive in the Dockerfile. Combined with the path traversal above, this means any file-write vulnerability can overwrite any file in the container, including binaries and cron jobs.

**Impact:** Full container compromise if any other vulnerability is chained.

### 1.3 Authentication Disabled by Default (HIGH)

**File:** `backend-api/app/settings_manager.py:225-226`

```python
default_env = {
    'AUTH_ENABLED': 'false',
    ...
}
```

When first deployed, authentication is **off**. Anyone who can reach port 8001 can upload files, start compression jobs, change settings, change the admin password, and download any compressed file.

**Impact:** Unauthorized access to the service, potential resource abuse, data exfiltration of compressed videos.

### 1.4 Passwords Stored in Plaintext (HIGH)

**Files:** `backend-api/app/config.py:9`, `settings_manager.py:195,218`

```python
AUTH_PASS: str = Field(default="changeme")
```

Passwords are stored in plaintext in `.env` and `settings.json` files, compared with `==` (not constant-time comparison), and transmitted via HTTP Basic Auth (base64, not encrypted unless TLS is used).

**Impact:** Password leakage from filesystem access, timing attacks on password comparison, credential interception on non-TLS connections.

### 1.5 SSE Stream Has No Authentication (HIGH)

**File:** `backend-api/app/main.py:828-838`

```python
@app.get("/api/stream/{task_id}")
async def stream(task_id: str):
```

The SSE progress endpoint has **no `Depends(basic_auth)`** dependency. Even if auth is enabled, anyone can subscribe to progress streams and see FFmpeg logs, file paths, encoding details, and system information for any task_id.

**Impact:** Information disclosure — internal file paths, hardware details, encoding parameters leaked to unauthenticated users.

### 1.6 Cancel and Some Endpoints Missing Auth (MEDIUM-HIGH)

**File:** `backend-api/app/main.py:694`

```python
@app.post("/api/jobs/{task_id}/cancel")
async def cancel_job(task_id: str):
```

The cancel endpoint, queue clear endpoint, and several GET settings endpoints lack authentication dependencies. An unauthenticated attacker can cancel any running job or clear the entire queue.

---

## 2. MEDIUM RISKS

### 2.1 CORS Allows All Origins

**File:** `backend-api/app/main.py:37-43`

```python
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    ...
)
```

Any website can make cross-origin requests to the API, including with credentials. If a user has the service running locally and visits a malicious website, that site can interact with the API through the user's browser — uploading files, starting jobs, downloading results, changing settings.

**Impact:** Cross-site request forgery (CSRF) from any website the user visits.

### 2.2 Disk Exhaustion via Uploads (MEDIUM)

The default `MAX_UPLOAD_SIZE_MB` is **51,200 MB (50 GB)**. With no authentication by default and no rate limiting, an attacker can fill the disk by uploading large files repeatedly. The cleanup scheduler runs every 15 minutes with a 1-hour default retention, leaving a window for abuse.

**Impact:** Denial of service via disk exhaustion on the host.

### 2.3 CPU/GPU Resource Exhaustion (MEDIUM)

Default worker concurrency is **4 parallel FFmpeg jobs**. With no authentication and no rate limiting, an attacker can queue many compression jobs, consuming all CPU/GPU resources. The `celery_app.control.revoke()` call for cancellation is best-effort.

**Impact:** Denial of service — host system becomes unresponsive due to encoding load.

### 2.4 SPA Catch-All Serves Arbitrary Paths (MEDIUM)

**File:** `backend-api/app/main.py:1428-1447`

```python
@app.get("/{full_path:path}")
async def serve_spa(full_path: str):
    file_path = frontend_build / full_path
    if file_path.is_file():
        return FileResponse(file_path, ...)
```

The `full_path` parameter is concatenated with the frontend build directory without normalization. While FastAPI/Starlette typically prevents `..` traversal in path parameters, this pattern is fragile and depends on framework behavior.

### 2.5 Sensitive Information in Error Responses (MEDIUM)

**File:** `backend-api/app/main.py:666-686`

Download error responses include internal file paths (`output_path`, `expected_path`), Celery task states, and Redis cache status. This leaks implementation details useful for further attacks.

### 2.6 Redis Without Authentication (MEDIUM)

**File:** `supervisord.conf:8`

```
command=redis-server --bind 127.0.0.1 --port 6379
```

Redis runs with no password. While bound to 127.0.0.1 (container-local), if the container's network namespace is shared with the host or other containers, Redis is accessible without authentication.

---

## 3. LOW RISKS

### 3.1 No Rate Limiting

No rate limiting on any endpoint — upload, compress, settings changes, login attempts. Brute-force attacks on Basic Auth credentials are trivial.

### 3.2 No TLS

The service listens on plain HTTP (port 8001). Basic Auth credentials are sent as base64-encoded plaintext. Intended for local network use, but any network observer can intercept credentials.

### 3.3 Subprocess Calls (Well-Handled)

FFmpeg and ffprobe commands are constructed using **list-based** `subprocess.run()`/`subprocess.Popen()`, not shell strings. User-controlled values (codec, preset, tune) are validated by Pydantic `Literal` types before reaching subprocess calls. This effectively prevents command injection.

The `start_time` and `end_time` fields are `Optional[str]` without strict validation, but they are passed as separate list arguments to FFmpeg (not through a shell), limiting injection risk to FFmpeg argument injection at worst.

### 3.4 Docker Image Supply Chain

The Dockerfile pulls from:
- `nvidia/cuda:12.2.0-devel-ubuntu22.04`
- `node:20-alpine`
- FFmpeg source from `ffmpeg.org`
- NVENC headers from `git.videolan.org`

These are standard, reputable sources. No suspicious third-party dependencies.

### 3.5 Python Dependencies

All dependencies in `requirements.txt` are well-known, mainstream packages (FastAPI, Celery, Redis, Pydantic, etc.) at specific versions. No suspicious or obscure packages.

### 3.6 History Module Path Injection

**File:** `worker/app/worker.py:1029`

```python
sys.path.insert(0, '/app')
import importlib
hm = importlib.import_module('backend.history_manager')
```

The worker inserts `/app` into `sys.path` and dynamically imports modules. Inside the container this is controlled, but it's a code smell — if an attacker could write a `backend/` directory or `backend.py` to `/app`, they could execute arbitrary code.

---

## 4. POSITIVE SECURITY OBSERVATIONS

| Aspect | Assessment |
|--------|-----------|
| **No shell=True** | All subprocess calls use list arguments, preventing shell injection |
| **Pydantic validation** | Codec, preset, tune values are `Literal` types — only whitelisted values accepted |
| **Chunked uploads** | Upload reads in 8KB chunks with size checking, preventing OOM |
| **File cleanup** | Automatic cleanup scheduler prevents indefinite storage of user files |
| **Settings file permissions** | `settings.json` and `.env` are written with mode `0o600` |
| **Redis bound to localhost** | Redis only listens on 127.0.0.1 inside the container |
| **No outbound connections** | The application makes no outbound network calls — no telemetry, no analytics |
| **Timeouts on subprocess** | Hardware detection commands have 2-5s timeouts |
| **Cancellation support** | Jobs can be cancelled, and FFmpeg processes are terminated |

---

## 5. RISK MATRIX SUMMARY

| # | Risk | Severity | Exploitable Without Auth | Requires Network Exposure |
|---|------|----------|--------------------------|---------------------------|
| 1.1 | Path traversal via filename | HIGH | Yes | Yes |
| 1.2 | Container runs as root | HIGH | N/A | N/A |
| 1.3 | Auth disabled by default | HIGH | N/A | Yes |
| 1.4 | Plaintext passwords | HIGH | No | Yes (for interception) |
| 1.5 | SSE stream unauthenticated | HIGH | Yes | Yes |
| 1.6 | Cancel/clear missing auth | MEDIUM-HIGH | Yes | Yes |
| 2.1 | CORS wildcard | MEDIUM | Yes (via browser) | No (local access sufficient) |
| 2.2 | Disk exhaustion | MEDIUM | Yes | Yes |
| 2.3 | CPU/GPU exhaustion | MEDIUM | Yes | Yes |
| 2.4 | SPA path handling | MEDIUM | Yes | Yes |
| 2.5 | Info in error responses | MEDIUM | Yes | Yes |
| 2.6 | Redis no auth | MEDIUM | Depends on network | Depends on network |

---

## 6. RECOMMENDATIONS FOR SAFE USAGE

1. **Enable authentication immediately** after deployment (`AUTH_ENABLED=true`)
2. **Do not expose port 8001 to the internet** — use only on trusted local networks
3. **Place behind a reverse proxy** (nginx/Caddy) with TLS if network access is needed
4. **Use firewall rules** to restrict access to trusted IPs only
5. **Monitor disk usage** — set reasonable `MAX_UPLOAD_SIZE_MB` and `FILE_RETENTION_HOURS`
6. **Review Docker volume mounts** — only mount necessary directories, avoid mounting sensitive host paths

---

## 7. CONCLUSION

This is a well-structured, legitimate self-hosted application. It is **not malicious**. The primary risks stem from its design as a local/home-lab tool being deployed without authentication on a potentially reachable network. The path traversal via filename is the most concerning code-level vulnerability. For its intended use case (personal video compression on a local machine), the risk level is acceptable with authentication enabled and proper network isolation.
