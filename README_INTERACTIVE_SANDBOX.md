# Interactive Sandbox Setup (local)

This project now includes an optional interactive sandbox to run small Python/JS snippets in an isolated runner.

Quick start:

1. Ensure Docker is installed locally.
2. Build the sandbox image:

```bash
cd backend/sandbox
docker build -t xss_sandbox_image .
```

Security hardening (recommended)
- Use the provided seccomp profile to restrict syscalls. When running the image directly with docker, Docker must be given the absolute path to the profile:

```bash
SEC=$(pwd)/backend/sandbox/seccomp_profile.json
docker run --rm --network none -i --security-opt no-new-privileges --security-opt seccomp=$SEC --pids-limit=64 --memory=128m --cpus=0.5 --read-only --tmpfs /tmp:rw,size=16m xss_sandbox_image
```

- The application already attempts to use resource limits and no-new-privileges when invoking Docker automatically. If Docker is not available the request is rejected with HTTP 503.

3. Set the admin token (required to use the sandbox):

```powershell
$env:ADMIN_TOKEN = "your-secret-token"
```

4. Start the app:

```bash
uvicorn backend.main:app --reload
```

5. Open `/tutorials`, paste code, enter the admin token and Run.

Notes & security:
- `ALLOW_LOCAL_SANDBOX=1` enables an unisolated local runner. It executes code directly on the host; use it only for local development.
- Keep ADMIN_TOKEN secret. Do NOT expose the token in public deployments.
- For production use, additional hardening (seccomp, AppArmor, resource limits) is required.

