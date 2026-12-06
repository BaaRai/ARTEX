# Token and speed baseline

Every speed or cost change is measured on the same fixed task, against a lab
target you are authorized to test (for example OWASP Juice Shop in Docker).

1. Start the lab target and create one ARTEX task with a fixed goal.
2. Let it finish (or stop it after a fixed time, such as 30 minutes).
3. Run `python3 scripts/benchmark/token_report.py --task <id>` and paste the table below.
4. Note wall-clock time and the number of verified findings.

## Results

| date | change | backend | input tokens | output tokens | cache read % | wall time | findings |
| --- | --- | --- | --- | --- | --- | --- | --- |
| | baseline (old defaults) | | | | | | |
