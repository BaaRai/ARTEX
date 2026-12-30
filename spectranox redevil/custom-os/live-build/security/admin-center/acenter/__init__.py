"""Spectranox Admin Center: the server side of the super admin website.

    security   passwords, one-time codes, roles and permissions, sign-in throttling
    store      the console's own database (administrators, sessions, audit log, directory)
    audit      the tamper-evident record of everything an administrator did
    backend    the bridge to the vendor console (spectranox-admin.py) and the license database
    layers     guardrail layers: checking them, writing them, and the effective result per device
    api        the HTTP API the web pages call
"""

VERSION = "1.0.0"
