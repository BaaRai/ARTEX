"""The servers on the internet of scripts/test-vpn.sh stack, on port 80.

- lab.test and every name below it is the target. It answers with the address of
  the client. /slow/... goes on answering for a minute.
- llm.test is an OpenAI-compatible model that gives the orders of the test: the
  worker of the task asks it what to do, and it answers with the tool call that was
  posted to 127.0.0.1:9000. So the commands of the test take the way of the product.
- hook.test receives webhooks.

Each request is logged as "hit ADDRESS HOST PATH".
"""
import collections
import http.server
import json
import threading
import time


class Orders:
    """Hands tool calls to the worker, one at a time, and collects the results."""

    def __init__(self):
        self.changed = threading.Condition()
        self.waiting = collections.deque()
        self.results = {}
        self.current = None
        self.number = 0
        self.asked = 0  # requests of the worker; only the newest is answered

    def run(self, order, timeout):
        """Called by the test: returns the result of one tool call, or None."""
        with self.changed:
            self.number += 1
            # Started with the time: a worker that starts again reads old results.
            call = f"call_{time.time_ns()}_{self.number}"
            self.waiting.append((call, order))
            self.changed.notify_all()
            self.changed.wait_for(lambda: call in self.results, timeout)
            if call not in self.results:
                self.waiting = collections.deque(w for w in self.waiting if w[0] != call)
                if self.current and self.current[0] == call:
                    self.current = None
            return self.results.pop(call, None)

    def next(self, messages):
        """Called for the worker: returns the next tool call, or None if there is
        none for a while or the worker has asked again meanwhile."""
        with self.changed:
            self.asked += 1
            mine = self.asked
            self.changed.notify_all()
            if self.current:
                for message in messages:
                    if message.get("tool_call_id") == self.current[0]:
                        self.results[self.current[0]] = text(message["content"])
                        self.current = None
                        self.changed.notify_all()
                        break
            # An order without a result is given again: its answer was cut off.
            self.changed.wait_for(lambda: self.current or self.waiting or self.asked != mine, 100)
            if self.asked != mine:
                return None
            if not self.current and self.waiting:
                self.current = self.waiting.popleft()
            return self.current


def text(content):
    if isinstance(content, str):
        return content
    return "\n".join(part.get("text", "") for part in content)


orders = Orders()


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        address, host = self.client_address[0], self.headers.get("Host", "-")
        print("hit", address, host, self.path, flush=True)
        if self.path.startswith("/slow/"):
            self.slow()
        elif self.headers.get("Host", "").startswith("llm.test") and self.command == "POST":
            self.model(json.loads(self.body()))
        else:
            self.body()
            self.answer(address, "image/png" if self.path.endswith(".png") else "text/plain")

    do_POST = do_HEAD = do_GET

    def body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0)))

    def answer(self, content, kind="application/json"):
        content = content.encode()
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(content)

    def slow(self):
        self.send_response(200)
        self.send_header("Connection", "close")
        self.end_headers()
        end = "complete"
        try:
            for _ in range(120):
                self.wfile.write(b".")
                self.wfile.flush()
                time.sleep(0.5)
        except OSError:
            end = "cut"
        print("slow", end, self.path, flush=True)
        self.close_connection = True

    def model(self, request):
        tools = [t["function"]["name"] for t in request.get("tools") or []]
        message = {"role": "assistant", "content": "Nothing to do."}
        if "RawHTTP" in tools:  # only the worker has it
            order = orders.next(request["messages"])
            if order:
                call, (name, arguments) = order
                message = {"role": "assistant", "content": None, "tool_calls": [{
                    "id": call, "type": "function", "function": {"name": name, "arguments": json.dumps(arguments)}}]}
            else:
                message = {"role": "assistant", "content": None, "tool_calls": [{
                    "id": f"idle_{time.time_ns()}", "type": "function",
                    "function": {"name": "LS", "arguments": json.dumps({"path": "."})}}]}
        self.answer(json.dumps({
            "id": "x", "object": "chat.completion", "created": int(time.time()), "model": "test",
            "choices": [{"index": 0, "message": message,
                         "finish_reason": "tool_calls" if message.get("tool_calls") else "stop"}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}}))

    def log_message(self, *args):
        pass


class Control(http.server.BaseHTTPRequestHandler):
    """POST {"tool", "input", "timeout"} runs a tool call and answers with its result."""

    def do_POST(self):
        order = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        result = orders.run((order["tool"], order["input"]), order["timeout"])
        self.send_response(504 if result is None else 200)
        self.end_headers()
        self.wfile.write((result or "no result").encode())

    def log_message(self, *args):
        pass


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass  # connections that the test cuts


threading.Thread(target=Server(("127.0.0.1", 9000), Control).serve_forever, daemon=True).start()
Server(("", 80), Handler).serve_forever()
