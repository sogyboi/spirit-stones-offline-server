# Quickstart

Run the synthetic demo first. It exercises the HTTP service with disposable data and works with the Python standard library. The Android SDK and original-game files come into play for separate workflows.

## Before you start

- Open a terminal in the cloned repository at the directory that contains `server/`.
- Confirm that `python --version` launches Python 3.11 or newer. On Windows, `py -3` is an alternative. Some Linux systems use `python3`. Use the same interpreter for each command.
- Use an ordinary user account. The loopback demo uses an unprivileged port.

## Start the server

### Windows PowerShell

~~~powershell
$stateDir = Join-Path $env:TEMP 'spirit-stones-demo-state'
python -B server/run_local.py --state-dir $stateDir --port 8443
~~~

### Linux or macOS

~~~sh
state_dir="${TMPDIR:-/tmp}/spirit-stones-demo-state"
python3 -B server/run_local.py --state-dir "$state_dir" --port 8443
~~~

Keep that terminal open. In a second terminal or browser, check [http://127.0.0.1:8443/healthz](http://127.0.0.1:8443/healthz).

In Windows PowerShell, use `curl.exe`.

~~~powershell
curl.exe -sS -i http://127.0.0.1:8443/healthz
~~~

On Linux or macOS, use `curl`.

~~~sh
curl -sS -i http://127.0.0.1:8443/healthz
~~~

The synthetic demo returns HTTP 503 with JSON on `/healthz`. This endpoint reports whether all production game data is present. The demo leaves that readiness gate closed and reports `data.status` as `unhealthy`. An HTTP response confirms that the service is listening. Run the automated check below to verify the expected demo behavior. Stop the interactive server with Ctrl+C in its own terminal. Use a new `--state-dir` to test a fresh state.

## Run the automated check

~~~sh
python -B server/smoke_public.py
~~~

The check launches a local server with disposable state, checks readiness and synthetic account login and account reads, and stops the process. A zero exit status indicates that the checks passed. The resulting evidence applies to the synthetic server workflow. For original-client compatibility, see [Android](android.md) and [Data and provenance](data-and-provenance.md).

## Troubleshoot startup

| Symptom | What to check |
| --- | --- |
| Python command is missing | Try `py -3 --version` on Windows or `python3 --version` on Linux and macOS. |
| Python cannot open the script | Run the command from the directory containing `server/`. |
| Port 8443 is in use | Stop the copy you already started, or check `python server/run_local.py --help` for a port override. Use the same port in the health URL. |
| Connection refused | Leave the server running and check the address shown when it starts. A second device has a different loopback interface. |
| Browser switches to HTTPS | Enter the full `http://127.0.0.1:8443/healthz` URL. The demo uses HTTP on the local machine. |
| A game client cannot start or display content | Check the version of the client and whether the required authorized local assets and data are present. A successful health check covers the Python service. |

For persistent state, a private instance, and deployment scope, see [Server configuration](self-hosting.md).
