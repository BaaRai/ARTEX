"""pytest setup for the Spectranox device modules (test runs only; the OS never loads this file).

The device modules read their state folders from environment variables when they are first imported. If a
test module imports one of them before its own sandbox is set, that copy writes its licence records, provider
keys and AI settings into the real /var/lib/spectranox. This file points every state folder at one temporary
directory before any test module is imported, so a test run can never change the machine's own state.
"""
import os
import tempfile

_SANDBOX = tempfile.mkdtemp(prefix="spx-pytest-")
_STATE_PATHS = {
    "SPECTRANOX_CONTROL_VAR": os.path.join(_SANDBOX, "var"),
    "SPECTRANOX_CONTROL_ETC": os.path.join(_SANDBOX, "etc"),
    "SPECTRANOX_CONTROL_LIB": os.path.join(_SANDBOX, "lib"),
    "SPECTRANOX_CONTROL_RUN": os.path.join(_SANDBOX, "run"),
    "SPECTRANOX_GUARD_VAR": os.path.join(_SANDBOX, "var", "guard"),
    "SPECTRANOX_GUARD_ETC": os.path.join(_SANDBOX, "etc"),
    "SPECTRANOX_GUARD_RUN": os.path.join(_SANDBOX, "grun"),
    "SPECTRANOX_GUARD_CONFIG": os.path.join(_SANDBOX, "no-guard-config.json"),
    "SPECTRANOX_UPDATE_ROOT": os.path.join(_SANDBOX, "root"),
    "SPECTRANOX_MODELS_STAGING": os.path.join(_SANDBOX, "staging"),
    "SPECTRANOX_CHAT_VAR": os.path.join(_SANDBOX, "var", "chat"),
    "SPECTRANOX_BUDGET_VAR": os.path.join(_SANDBOX, "var", "budget"),
}
for _name, _path in _STATE_PATHS.items():
    os.environ[_name] = _path
