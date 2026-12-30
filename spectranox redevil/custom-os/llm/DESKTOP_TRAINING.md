# Spectranox Desktop

## Shared development target

Use the desktop compatibility tag `spectranox-desktop:4k` from [the shared model specification](UNIFIED_MODEL.md). The unified trainer publishes this tag with the desktop JSON prompt. Its digest changes on publication. The historical desktop benchmark below used ID `29b15bb55557`. Check the digest with `docker exec spectranox-ollama ollama list` before comparing runs. Use `http://127.0.0.1:11434` on the host, `http://10.0.2.2:11434` inside VirtualBox and `http://ollama:11434` in the builder.

Use the desktop subcommand for these tests. Keep the conversation fixtures out of training. See [desktop verification](DESKTOP_VERIFICATION.md) for repeatable tests. Check for concurrent changes before syncing files into the desktop-4k share.

The desktop model reads one natural-language request and proposes one structured action. Examples train the interpretation of the request. A separate Linux executor checks the result, installed apps and existing policy, then presents the destination for approval. It never runs model-generated shell commands. Use a regular desktop account.

## Start

The running Spectranox live image can use the versioned copy in the existing VirtualBox share.

```sh
python3 -B /mnt/spectranox-knowledge/desktop-4k/spectranox-cli.py desktop --host http://10.0.2.2:11434
```

If VirtualBox chose its default mount point, replace `/mnt/spectranox-knowledge` with `/media/sf_spectranox-knowledge`. The older CLI on the mounted ISO stays unchanged. The updated build scripts package the new module on subsequent builds. In a build containing the new CLI, use `spectranox desktop` or type `/desktop` inside chat. The regular security chat is separate. Type `/status` to recheck Ollama and `/exit` to leave.

When the GPU is busy with training, put `SPECTRANOX_DESKTOP_CPU=1` before `python3` on the same command line. This asks Ollama to run the same desktop tag with three CPU threads. If the service is unreachable, the prompt reports that AI is offline. If a request times out, wait for the service to respond, check `/status` and submit the request again.

Use `desktop --preview` to inspect a proposed plan without opening anything. The model must be installed on the selected Ollama host as `spectranox-desktop:4k`. If Ollama is unavailable, the planner stops and prints a startup hint.

| Try saying | Intended result after approval |
|---|---|
| Open my calculator | Start a compatible calculator if installed |
| Open YouTube | Request the YouTube homepage in Firefox |
| Look up piano lessons | Open a web search for piano lessons |
| Play a song on YouTube | At `details>`, enter a title or genre like `neeve song`. Use `/cancel` to start over |
| Play bluegrass on YouTube | Search in a separate Firefox window and try the first matching video. Type `/stop` to close this window |
| Write a poem | Take no desktop action |

The planner remembers one unanswered question in memory. At `details>` it combines the next reply with that question. For a music or web search it preserves the spelling of your reply. A second ambiguous response clears the question so you can start over. The `/status` command leaves the question pending.

The supported actions are open_app, visit, search, play, clarify and other. Detection does not guarantee execution. Only registered GUI apps in /usr/bin can start. After approval, the music player uses the Linux guest's Selenium and geckodriver with an isolated Firefox profile. It checks the selected video ID and looks for advancing playback time outside an ad. This does not confirm sound from the speakers. If automation is missing, it opens the results for manual selection. Browser prompts or a changed page layout may prevent playback. The player window closes on /stop or /exit. Never approve an incorrect proposal.

Replay the 24 conversational checks without opening apps with `python -B simulate_desktop.py --out desktop-check.jsonl`. These are regression cases, separate from model accuracy measurements.

## Supply more examples

Each UTF-8 JSONL line is a labeled request. Use ordinary requests without secrets or private data. Targets are plain text. Missing or unsupported requests have empty values.

```json
{"request":"Could you pull up my calculator?","plan":{"action":"open_app","value":"calculator"}}
{"request":"Take me to example.org","plan":{"action":"visit","value":"example.org"}}
{"request":"Search the web for bird calls","plan":{"action":"search","value":"bird calls"}}
{"request":"Play piano music","plan":{"action":"play","value":"piano music"}}
{"request":"Open that thing","plan":{"action":"clarify","value":""}}
{"request":"Tell me a joke","plan":{"action":"other","value":""}}
```

To supply examples immediately, pass `--examples my_examples.jsonl` to the desktop command. Up to three similar examples enter each prompt through word overlap. These examples go to your selected Ollama endpoint. They do not modify the weights. Only use reviewed data. The benchmark uses no demonstrations.

To change weights, supply the full reviewed training file to `train_desktop.py --data`. Each training run starts from the cached foundation model. Combine earlier and new examples to retain prior coverage. Duplicates and overlap with the development tests cause training to stop. Keep the separate blind set out of future training data.

## Historical standalone training run

This section records how the original benchmark was produced. The shared training process in [UNIFIED_MODEL.md](UNIFIED_MODEL.md) owns the current model tags.

The source dataset in `desktop_4000.jsonl` is synthetic, generated from human-written templates with varied phrasing, targets, capitalization and occasional typos. Rebuild it only when you mean to regenerate the file. The exact dataset used is also recorded in `desktop-adapter-4k/train.jsonl`. It covers 640 app launches, 680 website requests, 620 web searches, 750 music requests, 660 missing-target cases and 650 unrelated or unsupported requests. This is a small desktop task benchmark. Results cannot be generalized to all OS interactions.

From the llm folder in PowerShell, using the installed CUDA environment and cached Qwen2.5-1.5B-Instruct snapshot, choose new output paths for each run.

```powershell
$root = 'C:/SpectranoxOS-Models'
$python = "$root/trainer-venv/Scripts/python.exe"
$base = "$root/hf-cache/hub/models--Qwen--Qwen2.5-1.5B-Instruct/snapshots/989aa7980e4cf806f80c7fef2b1adb7bc71aa306"
& $python -B train_desktop.py --base $base --data desktop_4000.jsonl --nf4 --epochs 2 --batch 10 --out adapter-next
& $python -B export_desktop.py --adapter adapter-next --llama "$root/llama-cpp" --out "$root/desktop-next"
docker exec -w /root/.ollama/desktop-next spectranox-ollama ollama create spectranox-desktop:next -f Modelfile
python -B eval_desktop.py --model spectranox-desktop:next --out adapter-next/results.jsonl desktop_eval.jsonl desktop_challenge.jsonl desktop_blind.jsonl
```

Use a new tag during evaluation to preserve the working model. The converter uses the locally installed llama.cpp Python conversion API. QLoRA trained 2,912,256 parameters in the final 12 transformer layers. The base weights remain intact. The exporter applies the learned low-rank changes and writes a Q8_0 GGUF for Ollama. The original security model, its adapter and its dataset are independent.

See [evaluation results](DESKTOP_RESULTS.md) for an action and target breakdown. Tests use mocked app launchers. To rerun them, use `python -B -m unittest test_desktop_planner`.
