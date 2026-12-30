# Spectranox desktop verification

The desktop terminal uses the local Ollama tag `spectranox-desktop:4k`. The tested build was `29b15bb55557`. The shared training pipeline may replace the model behind that tag. Each new digest needs a fresh run. See [the training notes](DESKTOP_TRAINING.md) for startup commands and [the shared model specification](UNIFIED_MODEL.md) for the relation between tags.

## Results on build `29b15bb55557`

The [final uninterrupted CPU replay](desktop-replay-29b15bb55557.jsonl) matched **444 of 444** expected actions and case-insensitive targets. The [earlier replay](desktop-verification.jsonl) matched 443. The model shortened `en.wikipedia.org` to `wikipedia.org`. After the planner started preserving an explicit subdomain, the [website rerun](desktop-sites-verified.jsonl) matched all 55 website checks. The entire suite then passed in one run.

The launcher check produced the same counts on Windows and Linux. It verified both approval and refusal for 270 actions, 144 clarification or no-action cases, 24 cancellations and six policy denials for `.gov` websites. A successful simulation assumes the requested app is installed. The 46 unit tests passed on both hosts.

## Run the checks

From the folder containing this file, run these commands in PowerShell with Ollama available on localhost.

```powershell
python -B -m unittest test_desktop_edges test_desktop_planner test_spectranox_cli.TestDesktopChat
python -X utf8 -B verify_desktop.py
```

The second command runs the installed model on CPU. It writes a JSON line for each check in `desktop-replay-<digest prefix>.jsonl`. A mismatch or a change of model during the run produces a nonzero exit status. To evaluate a model that is still training, pass `--after` followed by the full current digest. The command checks local model metadata every 30 seconds for up to four hours and runs once after it sees a changed digest twice. It does not train, publish, approve real launches or change the OS.

## What each file checks

| File | Purpose |
|---|---|
| `desktop_planner.py` | Sends requests to the model, holds one unresolved question, validates the chosen action and destination, asks for approval and tracks video progress. |
| `simulate_desktop.py` | Replays turns in preview mode against the actual local model. Compares the final action and target, ignoring differences in capitalization. It replaces policy checks with a stub and forbids execution. |
| `check_desktop_launches.py` | Sends successful predictions through the CLI's default policy in isolated sessions. Simulates a regular Linux user, installed programs, approval, refusal and player calls. It never starts applications. |
| `verify_desktop.py` | Runs both checks for one model digest. |
| `test_desktop_edges.py` | Exercises malformed model replies, offline recovery, reported speech, Unicode, website validation and player state changes. |
| `test_desktop_planner.py` | Checks the dataset, application selection, permissions, preview mode and clarification handling. |

## Test coverage

| Input | Checks | Focus |
|---|---:|---|
| `desktop-heldout.jsonl` | 156 | Earlier evaluation, challenge and blind requests converted to the conversational format |
| `desktop_scenarios.jsonl` | 24 | Original reproductions and follow-ups |
| `desktop_global.jsonl` | 72 | Typos, multilingual requests, corrections and cancellations |
| `desktop_fresh.jsonl` | 40 | Separate round with quotations, accents, help requests and reported speech |
| `desktop_variations.jsonl` | 108 | Matched variations of actions, titles, descriptions and searches |
| `desktop_intermediate.jsonl` | 44 | Earlier turns of longer conversations tested in isolation |

These 444 checks contain 442 distinct sequences. Two intermediate turns also occur as standalone cases. Twelve single-turn checks have a normalized match in the original synthetic training set. The suite has been used to improve the planner. Its score measures regressions on known scenarios. It cannot establish accuracy on arbitrary requests.

## Live desktop evidence

A terminal script entered real requests and answered the displayed approval prompts in the isolated VirtualBox test guest. It checked window names and the player's progress.

- [YouTube playback](desktop-live-verified.png) shows the response to `open youtube and play songs` followed by `neeve song`. The player observed advancing video time outside an ad. The test then used `/stop`. The selected result was *Neeve – Telugu Musical Dance Video*. Other songs can share that name.
- The Calculator and Mousepad windows appeared after approval. Declining Mousepad first cancelled the launch. A search preview kept the accents and ampersand in `Cafés & tea`.
- [CPU retry](desktop-live-browser.png) shows the visible Thunar and YouTube windows, the exact Wikipedia subdomain, a declined request, the default policy blocking a government domain, a cancellation and a successful `/status`. The initial GPU request timed out under training load. Firefox took longer to display its page title than the first window check allowed. A separate check confirmed both windows.
- Testing an unreachable endpoint printed `AI is offline`. Missing applications still require installation. Explicit approval, website policy, network availability and the browser's own prompts can prevent a launch or playback.
