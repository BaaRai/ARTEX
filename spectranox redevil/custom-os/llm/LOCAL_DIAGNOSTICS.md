# Local Linux diagnostics

In the interactive Spectranox terminal, enter `/plan system health` to see the
commands in order. Then enter `Check system health` to run them. From a Linux
shell, use `spectranox ask "Check system health"`.

| Request | What runs |
| --- | --- |
| Check system health | One second of CPU activity, memory and swap, then free space on the root filesystem |
| Show local network overview | Local interface addresses, interface counters, then socket totals |
| Show storage overview | Local storage devices, then root filesystem usage |
| Show processor specs, kernel version and uptime | CPU details, OS kernel release, then uptime and load |
| Check memory without saving | Memory and swap with no result file for this request |

Use commas or words such as “then” to specify order. Repeated checks produce
separate results. Each step needs approval under the configured inspection
policy and counts against the turn and session limits. If a plan exceeds the
turn limit, split it into shorter requests. An unrecognized preview stops
without running anything. Ordinary unrecognized chat requests can still go
to the general assistant.

## Reading results

The terminal displays the plan and current step. Longer checks show elapsed
seconds. Each completed tool prints its output and the export location.
The progress line shows completed and failed checks, saved files and the next
check. Independent checks continue after a utility reports an error or reaches
the ten-second timeout. Declining a check or pressing Ctrl+C while it runs
stops the remaining sequence.

When saving is enabled, each run gets a private directory under
`~/.local/state/spectranox/diagnostics/`. Files such as `01-memory.json` include
the step number, UTC start time, fixed command arguments, duration in seconds,
exit status and redacted output. A saved file can describe a failed check.
CPU usage, memory and disk results also include a plain-language `reading` when
the tool returns recognized columns. The CPU reading covers one second.
The memory reading uses available RAM, including reclaimable memory.
The disk reading covers the root filesystem only. Chat history receives the
request and a status summary. The diagnostic output stays local.
Review output for local addresses and machine details before sharing it.
“Without saving” skips result files only. Audit settings still apply.

## Local verification

From this directory, run `python -m unittest test_spectranox_cli.TestLocalChecks`.
The real-utility test is opt-in. With the local Kali builder image available,
run this in PowerShell to exercise all ten checks in a disposable container.

```powershell
docker run --rm --pull never --network none --cap-drop ALL --mount "type=bind,source=$($PWD.Path),target=/checks,readonly" --workdir /checks -e SPECTRANOX_TEST_LOCAL_UTILITIES=1 --entrypoint python3 spectranox/kali-os-builder -m unittest test_spectranox_cli.TestLocalChecks
```
