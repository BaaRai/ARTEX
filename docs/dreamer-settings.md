# Dreamer task settings

The task detail page has a Dreamer tab with a default-off, per-task switch.
Save persists the selection through the background service's authenticated
`GET`/`PUT /api/tasks/{id}/dreamer/settings` endpoint. Merely opening the page
does not enable it. The tab shows saved state, today's attempts, separate token
usage and the last completed pass. Reload refreshes that status.

When enabled and saved, Dreamer reviews existing records and adds unverified
facts or open intents to the task without per-item approval. These can affect
later steps. Turning Dreamer off and saving stops new additions. Existing
candidates, facts and intents remain. The Facts panel (#1255) shows the
record ID for new candidates saved by the background service (#1307).
Graph details label Dreamer facts as unverified and retain their original
storage state in the raw data.

Save sends the revision returned by the last read. On a conflict the tab
reloads the saved selection and asks the user to review it before saving
again. Other save failures trigger one read to check whether the write
succeeded. A failed read disables editing until a successful reload.
Controls are disabled during saves. Task navigation aborts old requests
so their responses cannot replace the next task's settings.

`web/scripts/dreamer-settings-browser.py` checks these behaviors against a
non-mock static build with fixture APIs at mobile and desktop widths. It makes
no live model requests.
