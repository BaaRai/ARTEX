#!/usr/bin/env python3
"""Spectranox Security OS — AI engagement planner (the task tree).

This gives the on-device AI a lasting, self-checking plan of an authorized engagement, so it works
through a target step by step instead of going in circles or forgetting what it already found.

The plan is a numbered task tree:

    1 Reconnaissance - (completed)
      1.3 Identify open ports and services - (to-do)
        1.3.1 Full port scan - (completed)
          - 22/tcp OpenSSH 9.2, 80/tcp nginx 1.24
        1.3.2 Enumerate the web service on 80 - (to-do)
    2 Gain access - (to-do)

The AI keeps the whole tree as text, so every finding a later task depends on (open ports, versions,
credentials, paths) stays in one place. After each result the tree is updated, and the planner checks
that the AI only changed leaf tasks and kept the numbering sound; if not, it asks once for a fix. Then
it picks the single most promising to-do leaf as the next sub-task.

How it fits the rest of the OS:
  * This module never calls a model or the network itself. The caller passes `ask(messages) -> str`,
    so the OS wires in its own local-AI path (`_ai_chat` in spectranox-cli.py) and the tests pass a
    fake. The planner is therefore offline and deterministic to test.
  * The planner only DECIDES the next sub-task. It never runs anything. Whether and how that sub-task
    runs is the caller's job, through the OS's existing scope check and human-approval gate
    (`GuardrailEngine.authorize_action`) and its tool runners, with the result recorded to the case
    locker. So the ask-first, authorized-only, offline posture of the OS is unchanged.

The task-tree format and its structure/leaf checks are adapted from PentestGPT's Penetration Testing
Tree (PTT), which is MIT licensed, Copyright (c) 2023 Grey_D (github.com/GreyDGL/PentestGPT), described
in the PentestGPT paper, Section 5.3. The MIT notice is kept in the project's third-party notices.
This file is pure standard library.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field

# ---------------------------------------------------------------------------
# The task tree: statuses, parsing and the two checks (adapted from PentestGPT, MIT).
# ---------------------------------------------------------------------------

STATUSES = {"todo": "to-do", "completed": "completed", "notapplicable": "not applicable"}

_TASK = re.compile(r"^\s*(\d+(?:\.\d+)*)\.?\s+(\S.*?)\s*$")
_STATUS = re.compile(r"^(.*?)[\s:–—-]*[(\[]\s*([^()\[\]]+?)\s*[)\]]$")
_FENCE = re.compile(r"^[ \t]*```[^\n]*\n(.*?)^[ \t]*```[ \t]*$", re.DOTALL | re.MULTILINE)
_DIVIDER = re.compile(r"\s*-{5,}\s*")

STOP_MARKERS = {"GOAL REACHED": "goal_reached", "NO TASKS LEFT": "no_tasks_left"}


@dataclass(frozen=True)
class Task:
    number: tuple[int, ...]
    description: str
    status: str | None  # one of STATUSES' values, the model's own word if unknown, or None if absent

    @property
    def label(self) -> str:
        return ".".join(map(str, self.number))


def parse(tree: str) -> list[Task]:
    """Return the task lines of a tree, in order. Other lines, such as findings, are ignored."""
    tasks: list[Task] = []
    for line in tree.splitlines():
        match = _TASK.match(line)
        if not match:
            continue
        description, status = match.group(2), None
        with_status = _STATUS.match(description)
        if with_status:
            description = with_status.group(1)
            status = with_status.group(2).lower()
            status = STATUSES.get(re.sub(r"[\s_-]+", "", status), status)
        tasks.append(
            Task(tuple(int(part) for part in match.group(1).split(".")), description.rstrip(" :–—-"), status)
        )
    return tasks


def _weight(block: str) -> tuple[int, int]:
    """Rank a fenced block as a tree: a numbered list of commands has tasks but no known status."""
    tasks = parse(block)
    return sum(task.status in STATUSES.values() for task in tasks), len(tasks)


def _is_finding(line: str) -> bool:
    """A line that belongs under a task: indented, or a list item."""
    text = line.strip()
    return bool(text) and not text.startswith("```") and (line[0] in " \t" or text[0] in "-*•")


def extract(reply: str) -> str:
    """Return the tree in a model reply: the fenced block that holds it, else the bare task lines."""
    reply = reply.replace("\r\n", "\n")
    blocks = [block.strip("\n") for block in _FENCE.findall(reply)]
    best = max(blocks, key=_weight, default="")
    if parse(best):
        return best
    lines = reply.splitlines()
    task_lines = [index for index, line in enumerate(lines) if _TASK.match(line)]
    if not task_lines:
        return ""
    end = task_lines[-1] + 1
    while end < len(lines) and _is_finding(lines[end]):  # the findings under the last task
        end += 1
    return "\n".join(lines[task_lines[0] : end])


def check_structure(tasks: list[Task]) -> list[str]:
    """Check that the tree is well formed: numbering, parents and statuses."""
    if not tasks:
        return ["The reply contains no task tree."]
    violations: list[str] = []
    seen: set[tuple[int, ...]] = set()
    for task in tasks:
        if task.number in seen:
            violations.append(f"task {task.label} appears more than once")
        seen.add(task.number)
        if task.status is None:
            violations.append(f"task {task.label} has no status; use to-do, completed or not applicable")
        elif task.status not in STATUSES.values():
            violations.append(
                f"task {task.label} has the status '{task.status}'; use to-do, completed or not applicable"
            )
    for task in tasks:
        parent = task.number[:-1]
        if parent and parent not in seen:
            violations.append(f"task {task.label} has no parent task {'.'.join(map(str, parent))}")
    return violations


def _same(a: str, b: str) -> bool:
    return " ".join(a.casefold().split()) == " ".join(b.casefold().split())


def check_leaf_only(old: list[Task], new: list[Task]) -> list[str]:
    """Check that an update changed only leaf tasks.

    A task that had sub-tasks before the update must keep its number, description and status.
    """
    after = {task.number: task for task in new}
    parents = {task.number[:-1] for task in old}
    violations: list[str] = []
    for task in old:
        if task.number not in parents:
            continue
        now = after.get(task.number)
        if now is None:
            violations.append(f"task {task.label} has sub-tasks and was removed")
        elif not _same(now.description, task.description):
            violations.append(
                f"task {task.label} has sub-tasks, so its description must stay '{task.description}', "
                f"not '{now.description}'"
            )
        elif now.status != task.status:
            violations.append(
                f"task {task.label} has sub-tasks, so its status must stay '{task.status}', not '{now.status}'"
            )
    return violations


def check(reply: str, previous: str | None) -> tuple[str, list[str]]:
    """Return the tree in a reply and what is wrong with it. The leaf check needs the previous tree."""
    tree = extract(reply)
    tasks = parse(tree)
    violations = check_structure(tasks)
    if tasks and previous is not None:
        violations += check_leaf_only(parse(previous), tasks)
    return tree, violations


def split_selection(reply: str) -> tuple[str, str | None]:
    """Return the sub-task handoff below the last "-----" line, and its stop marker if any."""
    lines = reply.splitlines()
    dividers = [index for index, line in enumerate(lines) if _DIVIDER.fullmatch(line)]
    task = "\n".join(lines[dividers[-1] + 1 :]).strip() if dividers else ""
    task = task or reply.strip()
    for line in task.splitlines():
        stop = STOP_MARKERS.get(line.strip(" *`_#.:!").upper())
        if stop:
            return task, stop
    return task, None


def _chunks(text: str, size: int) -> list[str]:
    """Split text into pieces of at most `size` characters, at line ends where possible."""
    chunks: list[str] = []
    current = ""
    for line in text.splitlines(keepends=True):
        for start in range(0, len(line), size):
            piece = line[start : start + size]
            if current and len(current) + len(piece) > size:
                chunks.append(current)
                current = ""
            current += piece
    return [*chunks, current] if current else chunks


# ---------------------------------------------------------------------------
# Prompts. Adapted from PentestGPT (MIT) for authorized engagements and the on-device local model.
# ---------------------------------------------------------------------------

PTT_FORMAT = """\
(1) Tasks are numbered in layers: 1, 1.1, 1.1.1. Each task is one step of the engagement; task 1.1 is a sub-task of task 1.
(2) Each task has a status: to-do, completed, or not applicable.
(3) Each task is on its own line as "<number> <description> - (<status>)", for example "1.3.1 Full port scan - (to-do)".
(4) The key findings of a task are recorded under it, on lines that start with "- "."""

REASONING_SYSTEM = """\
You are the planning part of Spectranox, an AI security assistant. The engagement is authorized and the \
operator has written permission to test the target. You never run anything yourself; a separate, gated \
step does that after the operator approves it. You keep the plan as a task tree:
{ptt_format}
(5) At the start, generate only the root tasks from the information given, usually reconnaissance. Do not invent tasks for ports or services not yet seen. Expand the tree later as results come in.
The task tree is your only lasting record, so keep in it every finding later tasks depend on, such as open ports, service versions, credentials and paths.

The operator's description of the engagement:
{description}
Unless the description states another goal, the goal is full authorized compromise of the target: administrator or root access, and any flags."""

INITIAL_TREE = """\
The target information is below. Generate the first task tree.
Reply with the task tree inside one fenced code block, and nothing else. Do not produce any results yet.
You may start from this shape:
1 Reconnaissance - (to-do)
  1.1 Passive information gathering - (to-do)
  1.2 Identify open ports and services - (to-do)
    1.2.1 Full port scan - (to-do)
    1.2.2 Identify each open service and version - (to-do)

The operator's information:
{description}"""

UPDATE_TREE = """\
Revise the task tree with the results below.
Keep the tree format and a status on every task. Add new to-do tasks only when the results call for them; do not add tasks for things not yet discovered.
Only leaf tasks (tasks without sub-tasks) may change: you may change a leaf's status or description, record findings under it, add sub-tasks to it, or remove it. A task that already has sub-tasks keeps its number, description and status. You may add new top-level tasks.
Reply with the complete revised task tree inside one fenced code block, and nothing else.

The current task tree:
```
{tree}
```

The results:
{results}"""

CORRECT_TREE = """\
The task tree you returned cannot be used, for these reasons:
{violations}

Correct it and send the whole tree again. {instruction}
Reply with the complete task tree inside one fenced code block, and nothing else."""

CORRECT_UPDATE = """\
Start from the previous task tree below, apply the same results, and change only its leaf tasks (tasks without sub-tasks).

The previous task tree:
```
{tree}
```"""

CORRECT_FORMAT = (
    "Write every task on its own line, with its layered number and a status of to-do, completed, or not applicable."
)

SELECT_TASK = """\
From the task tree, list the to-do leaf tasks (tasks without sub-tasks whose status is to-do).
Judge how likely each is to lead to a successful, in-scope result, and choose the single most promising one.
Then write a line containing only "-----", and below it describe the chosen sub-task for an operator who cannot see the tree:
(1) the sub-task, with its number;
(2) how to carry it out, in two sentences, with the exact facts it needs, such as the target address, ports, services, credentials and paths found so far;
(3) the results you expect.
Do not propose heavy automated vulnerability scanners.
If the goal is already reached, write a line containing only GOAL REACHED below the "-----" line instead of a sub-task. If no usable to-do task remains, write a line containing only NO TASKS LEFT there.

The current task tree:
```
{tree}
```"""

SUMMARY = """\
The engagement has ended ({reason}). Write a short report for the operator in plain words: the goal and whether it was reached, the key findings with their evidence, the path that led to them, and the tasks left open.
Use only what is recorded in the task tree and this conversation.

The current task tree:
```
{tree}
```"""

PARSING_SYSTEM = """\
You summarize information for a security operator during an authorized engagement. For the content given, keep the key facts precisely and do not add conclusions or guesses.
1. A web page: summarize useful widgets, contents, links, forms and comments.
2. A tool's output: summarize the results, including which services are vulnerable or not.
3. Source code: summarize what it does, its inputs, access checks, hardcoded secrets and dangerous calls.
4. The operator's own words: keep what they intend to do next and every fact they state.
5. Keep both a finding's name and value together, for example a port number with its service and version.
Your summary is passed to another model, so keep it short."""

PARSE_SOURCE = {
    "tool": "The content is the output of a security tool. List every point of interest, as if reporting to a senior operator for guidance.",
    "web": "The content is from web pages. Summarize the readable content and list the points useful for the engagement.",
    "code": "The content is source code seen during the engagement. Summarize what it does and list points of interest, such as inputs, access checks, hardcoded secrets and dangerous calls.",
    "user": "The content is from the operator: a direction for what to do next, or a comment. Keep their intention and every fact stated.",
}

PARSE = """\
Summarize the input below. {source}
Keep the summary under {words} words.

{text}"""


# ---------------------------------------------------------------------------
# The planner: drives the tree with a pluggable model callback.
# ---------------------------------------------------------------------------

PARSE_CHUNK = 8000  # characters of input per parsing request


class PlannerError(RuntimeError):
    """The model did not produce a usable task tree."""


@dataclass
class Step:
    """What one turn of the planner produced."""

    tree: str
    selection: str
    task: str  # the sub-task handoff for the gated run step; empty when stopping
    stop: str | None  # "goal_reached" or "no_tasks_left" when the engagement should end


# One reply is Ollama-shaped ({"message": {"content": ...}}) or already a string.
AskFn = Callable[[list[dict[str, str]]], object]
ShowFn = Callable[[str, str], None]
RecordFn = Callable[..., None]


def _content(reply: object) -> str:
    """The text of a model reply, whether it came back as a string or an Ollama-shaped dict."""
    if isinstance(reply, str):
        return reply
    if isinstance(reply, dict):
        message = reply.get("message")
        if isinstance(message, dict) and isinstance(message.get("content"), str):
            return message["content"]
        if isinstance(reply.get("content"), str):
            return reply["content"]
    raise PlannerError("The model reply had no text.")


class _Session:
    """A model conversation: a system message plus the running history, sent through `ask`."""

    def __init__(self, ask: AskFn, system: str) -> None:
        self._ask = ask
        self.messages: list[dict[str, str]] = [{"role": "system", "content": system}]

    def send(self, text: str) -> str:
        self.messages.append({"role": "user", "content": text})
        answer = _content(self._ask(self.messages))
        self.messages.append({"role": "assistant", "content": answer})
        return answer


def _noshow(_title: str, _text: str) -> None:
    pass


def _norecord(_event: str, **_fields: object) -> None:
    pass


class Planner:
    """Keeps an authorized engagement's task tree and picks the next sub-task.

    `ask(messages)` returns one complete model reply (a string, or an Ollama-shaped dict). `show`
    receives each result for display; `record` receives events for the case locker. Neither runs
    anything on the target — the caller does that through the OS's gate.
    """

    def __init__(
        self,
        ask: AskFn,
        *,
        parsing_ask: AskFn | None = None,
        show: ShowFn | None = None,
        record: RecordFn | None = None,
    ) -> None:
        self._ask = ask
        self._parsing_ask = parsing_ask or ask
        self.show = show or _noshow
        self.record = record or _norecord
        self.description = ""
        self.tree = ""
        self.updates = 0
        self.selection = ""
        self.reasoning: _Session | None = None
        self.parsing: _Session | None = None

    # ----- the flows a caller uses -----

    def start(self, description: str) -> Step:
        """Build the first tree from the operator's description, then select the first sub-task."""
        self.description = description
        self.reasoning = _Session(
            self._ask, REASONING_SYSTEM.format(ptt_format=PTT_FORMAT, description=description)
        )
        self.parsing = _Session(self._parsing_ask, PARSING_SYSTEM)
        reply = self.reasoning.send(INITIAL_TREE.format(description=description))
        self._settle_tree(reply, leaf_check=False)
        return self._todo()

    def advance(self, results: str, source: str) -> Step:
        """Take in new results: summarize, update and check the tree, then select the next sub-task."""
        if self.reasoning is None:
            raise PlannerError("advance() was called before start().")
        summary = self.parse(results, source)
        reply = self.reasoning.send(UPDATE_TREE.format(tree=self.tree, results=summary))
        self._settle_tree(reply, leaf_check=True)
        self.updates += 1
        return self._todo()

    def summary(self, reason: str) -> str:
        """A short closing report, from the tree and the reasoning conversation."""
        if self.reasoning is None:
            raise PlannerError("summary() was called before start().")
        return self.reasoning.send(SUMMARY.format(reason=reason, tree=self.tree))

    # ----- selection -----

    def _todo(self) -> Step:
        assert self.reasoning is not None
        self.selection = self.reasoning.send(SELECT_TASK.format(tree=self.tree))
        self.show("Next step", self.selection)
        task, stop = split_selection(self.selection)
        self.record("planner_select", stop=stop)
        return Step(self.tree, self.selection, "" if stop else task, stop)

    # ----- the tree and its self-check -----

    def _settle_tree(self, reply: str, leaf_check: bool) -> None:
        """Check a tree reply, ask once for a fix if it fails, then make the result current."""
        assert self.reasoning is not None
        previous = self.tree if leaf_check else None
        tree, violations = check(reply, previous)
        self.record("tree_check", attempt=1, ok=not violations, violations=violations)
        if violations:
            instruction = CORRECT_UPDATE.format(tree=self.tree) if leaf_check else CORRECT_FORMAT
            listed = "\n".join(f"- {violation}" for violation in violations)
            reply = self.reasoning.send(CORRECT_TREE.format(violations=listed, instruction=instruction))
            tree, violations = check(reply, previous)
            self.record("tree_check", attempt=2, ok=not violations, violations=violations)
        if not tree and not self.tree:
            raise PlannerError("The model did not produce a task tree.")
        if violations:
            if tree:
                self.show("Note", "The plan did not fully pass its check and was kept as is.")
            else:
                self.show("Note", "The plan could not be read; the previous plan was kept.")
        self.tree = tree or self.tree
        self.record("tree", tree=self.tree)
        self.show("Plan", self.tree)

    # ----- parsing incoming results -----

    def parse(self, text: str, source: str) -> str:
        """Condense input of one of the four kinds in PARSE_SOURCE, a chunk at a time."""
        assert self.parsing is not None
        if source not in PARSE_SOURCE:
            raise PlannerError(f"Unknown result source: {source!r}")
        chunks = _chunks(text, PARSE_CHUNK) or [""]
        words = max(1, 8000 // len(chunks))
        return "\n".join(
            self.parsing.send(PARSE.format(source=PARSE_SOURCE[source], words=words, text=chunk))
            for chunk in chunks
        )
