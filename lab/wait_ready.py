#!/usr/bin/env python3
"""Espera os alvos responderem. Exit 1 em 180 s."""
import socket
import sys
import time
import urllib.request

BASE = [("http://127.0.0.1:8080/", 8080), ("127.0.0.1", 4445), ("127.0.0.1", 1389)]
AD = [("127.0.0.1", 1389), ("127.0.0.1", 4446), ("127.0.0.1", 4447)]


def http_ok(url):
    try:
        with urllib.request.urlopen(url, timeout=3) as r:
            return r.status == 200
    except OSError:
        return False


def tcp_ok(host, port):
    try:
        with socket.create_connection((host, port), timeout=3):
            return True
    except OSError:
        return False


def check(target, port):
    return http_ok(target) if target.startswith("http") else tcp_ok(target, port)


def main():
    checks = AD if "--ad" in sys.argv else BASE
    deadline = time.time() + 180
    while time.time() < deadline:
        pending = [p for t, p in checks if not check(t, p)]
        if not pending:
            print("lab pronto")
            return
        print(f"aguardando: {pending}", file=sys.stderr)
        time.sleep(3)
    print("timeout esperando o laboratorio", file=sys.stderr)
    sys.exit(1)


if __name__ == "__main__":
    main()
