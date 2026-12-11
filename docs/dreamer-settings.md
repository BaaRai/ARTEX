# Dreamer task settings

The task detail page has a Dreamer tab with a default-off, per-task switch.
Save persists the selection through the background service's authenticated
`GET`/`PUT /api/tasks/{id}/dreamer/settings` endpoint. Merely opening the page
does not enable it. The tab shows saved state, today's attempts, separate token
usage and the last completed pass. Reload refreshes that status.

Candidates are display-only and linked from this tab to the Facts panel. They do
not become canonical facts, planner context or task-tool input. There is no
per-candidate approval step. Enabling Dreamer requires the background service
PR; the candidate storage and display are supplied by #1255.

Load failures disable editing until a successful reload. Save failures preserve
the unsaved selection. Controls are disabled during saves, and task navigation
aborts old requests so their responses cannot replace the next task's settings.

`web/scripts/dreamer-settings-browser.py` checks these behaviors against a
non-mock static build with fixture APIs at mobile and desktop widths. It makes
no live model requests.
