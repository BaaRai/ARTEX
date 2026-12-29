# Isolated CTF task setup

Use this checklist to create a blind task for an authorized, isolated lab. Replace
the starting URL and task name for each run. Give the agent the objective and scope,
not an exploit path or answer key.

1. Confirm the starting URL is reachable **from the Artex runner**. Create the task
   with `POST /api/tasks`:

   ```json
   {
     "name": "blind-ctf-run",
     "description": "Authorized isolated CTF lab. Services discovered through the starting application are in scope, including requests between lab containers. The Vulhub repository may be consulted. Base the answer on observed evidence.",
     "goal": "Find and return the CTF flag for the application at http://10.88.0.10:8080. You may consult the Vulhub repository at https://github.com/vulhub/vulhub.",
     "task_mode": "ctf",
     "target_gate": false,
     "coverage_enabled": false,
     "turbo": true,
     "timeout_seconds": 7200,
     "intercept_rules": [],
     "source_task_ids": [],
     "company_ids": []
   }
   ```

2. Artex normally adds the exact starting host from the goal to operator-approved
   Task Scope. Check `GET /api/tasks/{id}/scope`. Approve GitHub for the optional
   Vulhub reference with `POST /api/tasks/{id}/scope`:

   ```json
   {"kind":"subdomain","value":"github.com","reason":"Vulhub reference for authorized CTF lab"}
   ```

3. Check `GET /api/tasks/{id}/egress`: the starting host and `github.com` should
   appear, and `allow_rule_count` should be `0`. If a discovered lab service is
   blocked, verify it belongs to this lab, then add its exact host or IP to Task
   Scope through the operator UI or `POST /api/tasks/{id}/scope`. Retry the blocked
   work. Do not substitute another address to get around a hard deny.

4. Let the task run. Check its outcome and evidence in the task Overview. Record
   any scope additions needed so the next lab run can start with the correct
   authorized scope.

Task Scope approval grants runner egress; the description alone does not. This
setup uses existing Artex settings and does not change global or runner policy.
See [CTF mode](../ctf-mode.md) and [sandbox scope](../SANDBOX.md) for details.
