#!/usr/bin/env python3
"""Tests for spectranox_ai_providers.py.

Every route is exercised against loopback fake servers (http.server in threads) that record the
requests, so the tests check the exact bodies and headers that would go to a real service.
No test contacts an outside host.
"""

import http.server
import importlib.util
import json
import os
import socket
import sys
import threading
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
_PATH = os.path.join(HERE, "spectranox_ai_providers.py")
_SPEC = importlib.util.spec_from_file_location("spectranox_ai_providers_under_test", _PATH)
P = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = P
_SPEC.loader.exec_module(P)

API_KEY = "sk-ant-test-0123456789abcdefSECRETwxyz"
OPENAI_KEY = "sk-proj-test-9876543210ZYXWVUTsecret"
CLOUD_TOKEN = "spx1.abcdef0123456789abcdef.cloudtokenSECRET42"


class FakeServer:
    """A loopback HTTP server that records requests and plays back scripted responses.

    A response is a dict: status, headers, body (bytes, str or JSON-able), or chunks (a list of
    bytes written one by one with no Content-Length; the connection then closes), delay (seconds).
    `responder` (a callable taking the recorded request) overrides the queue when set.
    """

    def __init__(self):
        self.requests = []
        self.queue = []
        self.responder = None
        owner = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _handle(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                try:
                    body = json.loads(raw) if raw else None
                except ValueError:
                    body = raw
                rec = {"method": self.command, "path": self.path,
                       "headers": {k.lower(): v for k, v in self.headers.items()}, "body": body}
                owner.requests.append(rec)
                if owner.responder is not None:
                    resp = owner.responder(rec)
                elif owner.queue:
                    resp = owner.queue.pop(0)
                else:
                    resp = {"status": 200, "body": {}}
                if resp.get("delay"):
                    time.sleep(resp["delay"])
                self.send_response(resp.get("status", 200))
                for name, value in (resp.get("headers") or {}).items():
                    self.send_header(name, value)
                if "chunks" in resp:
                    self.send_header("Content-Type", resp.get("type", "text/event-stream"))
                    self.end_headers()
                    for chunk in resp["chunks"]:
                        self.wfile.write(chunk)
                        self.wfile.flush()
                    return
                body = resp.get("body", b"")
                if not isinstance(body, (bytes, str)):
                    body = json.dumps(body)
                if isinstance(body, str):
                    body = body.encode("utf-8")
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _safe_handle(self):
                try:
                    self._handle()
                except (BrokenPipeError, ConnectionResetError):
                    pass                     # the client gave up first (timeout tests)

            do_GET = _safe_handle
            do_POST = _safe_handle

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        self.port = self.httpd.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05},
                                       daemon=True)
        self.thread.start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def sse(*events):
    """Server-sent-events bytes from (event, data) pairs; data is JSON-encoded unless a str."""
    out = b""
    for event, data in events:
        if not isinstance(data, str):
            data = json.dumps(data)
        if event:
            out += f"event: {event}\n".encode()
        out += f"data: {data}\n\n".encode()
    return out


def ndjson(*objs):
    return b"".join(json.dumps(o).encode() + b"\n" for o in objs)


class ServerCase(unittest.TestCase):
    def setUp(self):
        self.srv = FakeServer()
        self.addCleanup(self.srv.close)
        self.sleeps = []
        patcher = mock.patch.object(P, "_sleep", self.sleeps.append)
        patcher.start()
        self.addCleanup(patcher.stop)

    def ollama(self, **kw):
        b = {"ok": True, "route": "ollama", "provider": "builtin", "base_url": self.srv.url,
             "model": "spectranox-security-ai:latest", "headers": {},
             "label": "On this device: Spectranox 1.5B", "local": True, "tier": "1.5b",
             "options": {"num_ctx": 6144, "keep_alive": "5m", "max_tokens": 16000, "effort": None},
             "api_version": "2026-10-21", "allow_insecure": False}
        b.update(kw)
        return b

    def openai(self, **kw):
        b = {"ok": True, "route": "openai", "provider": "custom", "base_url": self.srv.url + "/v1",
             "model": "qwen2.5-7b", "headers": {"Authorization": "Bearer " + OPENAI_KEY},
             "label": "Custom server", "local": False, "tier": None,
             "options": {"max_tokens": 16000, "effort": None}, "allow_insecure": False}
        b.update(kw)
        return b

    def anthropic(self, **kw):
        b = {"ok": True, "route": "anthropic", "provider": "anthropic", "base_url": self.srv.url,
             "model": "claude-opus-5-5", "headers": {"x-api-key": API_KEY},
             "label": "Claude (Anthropic)", "local": False, "tier": None,
             "options": {"max_tokens": 16000, "effort": None}, "api_version": "2026-10-21",
             "allow_insecure": False}
        b.update(kw)
        return b

    def gateway(self, **kw):
        b = {"ok": True, "route": "spectranox", "provider": "spectranox",
             "base_url": self.srv.url + "/v1", "model": "spectranox-24b",
             "headers": {"Authorization": "Bearer " + CLOUD_TOKEN,
                         "X-Spectranox-Machine": "m-123", "X-Spectranox-Version": "2.0"},
             "label": "Spectranox Cloud", "local": False, "tier": "24b",
             "options": {"max_tokens": 16000, "effort": None}, "allow_insecure": False}
        b.update(kw)
        return b


MSGS = [{"role": "system", "content": "You are Spectranox."}, {"role": "user", "content": "hi"}]


# ------------------------------------------------------------------------------------------
class OllamaRouteTests(ServerCase):
    def test_chat_posts_the_exact_ollama_body_and_returns_the_common_shape(self):
        self.srv.queue.append({"body": {"model": "spectranox-security-ai:latest",
                                        "message": {"role": "assistant", "content": "Hello."},
                                        "done": True, "prompt_eval_count": 11, "eval_count": 3}})
        out = P.chat(self.ollama(), MSGS, temperature=0.2, repeat_penalty=1.1)
        req = self.srv.requests[0]
        self.assertEqual(req["path"], "/api/chat")
        self.assertEqual(req["body"], {
            "model": "spectranox-security-ai:latest", "messages": MSGS, "stream": False,
            "options": {"temperature": 0.2, "num_ctx": 6144, "repeat_penalty": 1.1},
            "keep_alive": "5m"})
        self.assertTrue(req["headers"]["user-agent"].startswith("spectranox-ai/"))
        self.assertEqual(out, {"message": {"role": "assistant", "content": "Hello."}, "done": True,
                               "usage": {"prompt_tokens": 11, "completion_tokens": 3},
                               "model": "spectranox-security-ai:latest", "route": "ollama"})

    def test_options_without_values_are_left_out_and_keep_alive_only_when_set(self):
        self.srv.queue.append({"body": {"message": {"content": "x"}, "done": True}})
        b = self.ollama(options={"num_ctx": None, "keep_alive": None})
        P.chat(b, MSGS)
        body = self.srv.requests[0]["body"]
        self.assertNotIn("options", body)
        self.assertNotIn("keep_alive", body)

    def test_an_explicit_num_ctx_argument_wins_over_the_backend_option(self):
        self.srv.queue.append({"body": {"message": {"content": "x"}, "done": True}})
        P.chat(self.ollama(), MSGS, num_ctx=2048)
        self.assertEqual(self.srv.requests[0]["body"]["options"], {"num_ctx": 2048})

    def test_a_stream_yields_the_pieces_in_order_until_done(self):
        self.srv.queue.append({"type": "application/x-ndjson", "chunks": [
            ndjson({"message": {"role": "assistant", "content": "Hel"}, "done": False}),
            ndjson({"message": {"role": "assistant", "content": "lo"}, "done": False}),
            ndjson({"message": {"role": "assistant", "content": ""}, "done": True,
                    "eval_count": 2})]})
        self.assertEqual(list(P.iter_chat(self.ollama(), MSGS)), ["Hel", "lo"])
        self.assertTrue(self.srv.requests[0]["body"]["stream"])

    def test_a_stream_line_with_error_raises_a_server_error(self):
        self.srv.queue.append({"chunks": [
            ndjson({"message": {"content": "a"}, "done": False}), ndjson({"error": "out of memory"})]})
        with self.assertRaises(P.ProviderError) as ctx:
            list(P.iter_chat(self.ollama(), MSGS))
        self.assertEqual(ctx.exception.code, "server")
        self.assertIn("out of memory", ctx.exception.message)

    def test_a_stream_that_stops_before_done_raises_instead_of_returning_a_partial_answer(self):
        self.srv.queue.append({"chunks": [ndjson({"message": {"content": "partial"}, "done": False})]})
        pieces = []
        with self.assertRaises(P.ProviderError) as ctx:
            for piece in P.iter_chat(self.ollama(), MSGS):
                pieces.append(piece)
        self.assertEqual(pieces, ["partial"])
        self.assertEqual(ctx.exception.code, "network")

    def test_list_models_reads_names_sizes_and_parameter_counts(self):
        self.srv.queue.append({"body": {"models": [
            {"name": "spectranox-security-ai:latest", "size": 1_100_000_000,
             "details": {"parameter_size": "1.5B"}},
            {"name": "tiny:latest", "size": 300 * 1024 * 1024, "details": {"parameter_size": "500M"}},
            {"name": "odd", "details": {}}]}})
        models = P.list_models(self.ollama())
        self.assertEqual(self.srv.requests[0]["path"], "/api/tags")
        self.assertEqual(self.srv.requests[0]["method"], "GET")
        self.assertEqual(models[0], {"id": "spectranox-security-ai:latest",
                                     "label": "spectranox-security-ai:latest",
                                     "params_b": 1.5, "size_mb": 1_100_000_000 // (1024 * 1024)})
        self.assertEqual(models[1]["params_b"], 0.5)
        self.assertEqual(models[1]["size_mb"], 300)
        self.assertIsNone(models[2]["params_b"])
        self.assertIsNone(models[2]["size_mb"])

    def test_a_missing_model_maps_to_not_found_without_a_retry(self):
        self.srv.queue.append({"status": 404, "body": {"error": "model 'x' not found"}})
        with self.assertRaises(P.ProviderError) as ctx:
            P.chat(self.ollama(), MSGS)
        self.assertEqual(ctx.exception.code, "not_found")
        self.assertEqual(ctx.exception.status, 404)
        self.assertEqual(len(self.srv.requests), 1)

    def test_an_empty_base_url_on_the_ollama_route_uses_the_default_local_address(self):
        call = P._prepare(self.ollama(base_url=""))
        self.assertEqual(call.base, P.DEFAULT_OLLAMA_BASE)


# ------------------------------------------------------------------------------------------
class OpenAIRouteTests(ServerCase):
    def test_a_custom_server_gets_sampling_parameters_and_no_stream_options(self):
        self.srv.queue.append({"body": {"model": "qwen2.5-7b", "choices": [
            {"index": 0, "message": {"role": "assistant", "content": "Yes."}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 5, "completion_tokens": 2, "total_tokens": 7}}})
        out = P.chat(self.openai(), [{"role": "user", "content": "hi"}], temperature=0.3,
                     top_p=0.9, num_ctx=4096, repeat_penalty=1.2)
        req = self.srv.requests[0]
        self.assertEqual(req["path"], "/v1/chat/completions")
        self.assertEqual(req["headers"]["authorization"], "Bearer " + OPENAI_KEY)
        self.assertEqual(req["headers"]["content-type"], "application/json")
        body = req["body"]
        self.assertEqual(set(body), {"model", "messages", "stream", "temperature", "top_p"})
        self.assertEqual(body["temperature"], 0.3)
        self.assertEqual(body["top_p"], 0.9)
        self.assertFalse(body["stream"])
        self.assertEqual(out["message"]["content"], "Yes.")
        self.assertEqual(out["usage"], {"prompt_tokens": 5, "completion_tokens": 2})
        self.assertEqual(out["route"], "openai")

    def test_the_openai_provider_never_gets_sampling_parameters(self):
        self.srv.queue.append({"body": {"choices": [{"message": {"content": "ok"}}]}})
        P.chat(self.openai(provider="openai"), MSGS, temperature=0.3, top_p=0.9)
        body = self.srv.requests[0]["body"]
        self.assertNotIn("temperature", body)
        self.assertNotIn("top_p", body)

    def test_no_native_tool_fields_are_sent_on_any_route(self):
        self.srv.queue.append({"body": {"choices": [{"message": {"content": "ok"}}]}})
        P.chat(self.openai(), MSGS)
        body = self.srv.requests[0]["body"]
        for key in ("tools", "tool_choice", "functions", "max_tokens"):
            self.assertNotIn(key, body)

    def test_a_trailing_slash_is_stripped_and_v1_is_never_appended_twice(self):
        self.srv.queue.append({"body": {"choices": [{"message": {"content": "ok"}}]}})
        P.chat(self.openai(base_url=self.srv.url + "/v1/"), MSGS)
        self.assertEqual(self.srv.requests[0]["path"], "/v1/chat/completions")

    def test_a_stream_skips_the_usage_chunk_and_null_content_and_ends_at_done(self):
        self.srv.queue.append({"chunks": [
            sse((None, {"choices": [{"index": 0, "delta": {"role": "assistant", "content": None}}]})),
            b": keep-alive comment\n\n",
            sse((None, {"choices": [{"index": 0, "delta": {"content": "Hel"}}]})),
            sse((None, {"choices": [{"index": 0, "delta": {"content": "lo"},
                                     "finish_reason": None}]})),
            sse((None, {"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]})),
            sse((None, {"choices": [], "usage": {"prompt_tokens": 3, "completion_tokens": 2}})),
            sse((None, "[DONE]")),
            sse((None, {"choices": [{"delta": {"content": "after done"}}]}))]})
        self.assertEqual(list(P.iter_chat(self.openai(), MSGS)), ["Hel", "lo"])
        body = self.srv.requests[0]["body"]
        self.assertTrue(body["stream"])
        self.assertEqual(body["stream_options"], {"include_usage": True})

    def test_a_stream_cut_off_before_done_or_a_finish_reason_raises(self):
        self.srv.queue.append({"chunks": [sse((None, {"choices": [{"delta": {"content": "half"}}]}))]})
        with self.assertRaises(P.ProviderError) as ctx:
            list(P.iter_chat(self.openai(), MSGS))
        self.assertEqual(ctx.exception.code, "network")

    def test_an_error_object_inside_a_stream_raises(self):
        self.srv.queue.append({"chunks": [sse((None, {"error": {"message": "engine died"}}))]})
        with self.assertRaises(P.ProviderError) as ctx:
            list(P.iter_chat(self.openai(), MSGS))
        self.assertEqual(ctx.exception.code, "server")

    def test_list_models_reads_data_ids(self):
        self.srv.queue.append({"body": {"object": "list", "data": [{"id": "a"}, {"id": "b"}, {}]}})
        models = P.list_models(self.openai())
        self.assertEqual(self.srv.requests[0]["path"], "/v1/models")
        self.assertEqual([m["id"] for m in models], ["a", "b"])
        self.assertEqual(models[0], {"id": "a", "label": "a", "params_b": None, "size_mb": None})

    def test_an_openai_insufficient_quota_429_maps_to_credits_and_is_not_retried(self):
        self.srv.queue.append({"status": 429, "body": {"error": {
            "message": "You exceeded your current quota", "type": "insufficient_quota",
            "code": "insufficient_quota"}}})
        with self.assertRaises(P.ProviderError) as ctx:
            P.chat(self.openai(provider="openai"), MSGS)
        self.assertEqual(ctx.exception.code, "credits")
        self.assertEqual(len(self.srv.requests), 1)
        self.assertEqual(self.sleeps, [])


# ------------------------------------------------------------------------------------------
class AnthropicRouteTests(ServerCase):
    REPLY = {"id": "msg_1", "type": "message", "role": "assistant", "model": "claude-opus-5-5",
             "content": [{"type": "text", "text": "Part one. "},
                         {"type": "thinking", "thinking": "hidden"},
                         {"type": "text", "text": "Part two."}],
             "stop_reason": "end_turn", "usage": {"input_tokens": 20, "output_tokens": 6}}

    def test_chat_sends_the_exact_messages_request_with_fallback_header_and_field(self):
        self.srv.queue.append({"body": self.REPLY})
        out = P.chat(self.anthropic(), MSGS, temperature=0.7, top_p=0.9, num_ctx=4096,
                     repeat_penalty=1.1)
        req = self.srv.requests[0]
        self.assertEqual(req["method"], "POST")
        self.assertEqual(req["path"], "/v1/messages")
        h = req["headers"]
        self.assertEqual(h["x-api-key"], API_KEY)
        self.assertEqual(h["anthropic-version"], "2026-10-21")
        self.assertEqual(h["anthropic-beta"], "server-side-fallback-2026-07-01")
        self.assertEqual(h["content-type"], "application/json")
        self.assertNotIn("authorization", h)
        body = req["body"]
        self.assertEqual(set(body), {"model", "max_tokens", "messages", "stream", "system",
                                     "fallbacks"})
        self.assertEqual(body["model"], "claude-opus-5-5")
        self.assertEqual(body["max_tokens"], 16000)
        self.assertEqual(body["fallbacks"], "default")
        self.assertFalse(body["stream"])
        self.assertEqual(body["messages"], [{"role": "user", "content": "hi"}])
        self.assertTrue(body["system"].startswith("You are Spectranox.\n\nRuntime note:"))
        self.assertIn("(Claude (Anthropic))", body["system"])
        self.assertEqual(out, {"message": {"role": "assistant", "content": "Part one. Part two."},
                               "done": True, "usage": {"prompt_tokens": 20, "completion_tokens": 6},
                               "model": "claude-opus-5-5", "route": "anthropic"})

    def test_sampling_thinking_and_tool_choice_are_never_sent(self):
        self.srv.queue.append({"body": self.REPLY})
        P.chat(self.anthropic(), MSGS, temperature=0.1, top_p=0.5)
        body = self.srv.requests[0]["body"]
        for key in ("temperature", "top_p", "top_k", "thinking", "tool_choice", "tools"):
            self.assertNotIn(key, body)

    def test_a_model_outside_the_list_gets_no_fallback_header_or_field(self):
        self.srv.queue.append({"body": self.REPLY})
        P.chat(self.anthropic(model="claude-haiku-4-5"), MSGS)
        req = self.srv.requests[0]
        self.assertNotIn("anthropic-beta", req["headers"])
        self.assertNotIn("fallbacks", req["body"])

    def test_effort_and_max_tokens_come_from_the_backend_options(self):
        self.srv.queue.append({"body": self.REPLY})
        P.chat(self.anthropic(options={"max_tokens": 4000, "effort": "high"}), MSGS)
        body = self.srv.requests[0]["body"]
        self.assertEqual(body["max_tokens"], 4000)
        self.assertEqual(body["output_config"], {"effort": "high"})

    def test_a_bearer_authorization_header_is_sent_as_x_api_key(self):
        self.srv.queue.append({"body": self.REPLY})
        P.chat(self.anthropic(headers={"Authorization": "Bearer " + API_KEY}), MSGS)
        h = self.srv.requests[0]["headers"]
        self.assertEqual(h["x-api-key"], API_KEY)
        self.assertNotIn("authorization", h)

    def test_message_conversion_lifts_system_drops_leading_assistant_merges_and_ends_on_user(self):
        system, turns = P._anthropic_messages(P._clean_messages([
            {"role": "system", "content": "S"},
            {"role": "assistant", "content": "greeting"},
            {"role": "user", "content": "a"},
            {"role": "user", "content": "b"},
            {"role": "assistant", "content": "c"},
            {"role": "assistant", "content": "d"}]))
        self.assertEqual(system, "S")
        self.assertEqual(turns, [{"role": "user", "content": "a\n\nb"},
                                 {"role": "assistant", "content": "c\n\nd"},
                                 {"role": "user", "content": "Continue."}])

    def test_an_empty_conversation_becomes_a_single_continue_message(self):
        system, turns = P._anthropic_messages([])
        self.assertEqual(system, "")
        self.assertEqual(turns, [{"role": "user", "content": "Continue."}])

    def test_without_a_system_message_the_runtime_note_is_the_system_text(self):
        self.srv.queue.append({"body": self.REPLY})
        P.chat(self.anthropic(), [{"role": "user", "content": "hi"}])
        self.assertEqual(self.srv.requests[0]["body"]["system"],
                         P.runtime_note(self.anthropic()))

    def test_a_refusal_raises_refused_with_the_category(self):
        reply = dict(self.REPLY, stop_reason="refusal", stop_details={"category": "cyber"},
                     content=[])
        self.srv.queue.append({"body": reply})
        with self.assertRaises(P.ProviderError) as ctx:
            P.chat(self.anthropic(), MSGS)
        self.assertEqual(ctx.exception.code, "refused")
        self.assertIn("The online model declined this request", ctx.exception.message)
        self.assertIn("cyber", ctx.exception.message)
        self.assertEqual(len(self.srv.requests), 1)

    def test_a_max_tokens_stop_returns_the_text_as_is(self):
        self.srv.queue.append({"body": dict(self.REPLY, stop_reason="max_tokens")})
        self.assertEqual(P.chat(self.anthropic(), MSGS)["message"]["content"],
                         "Part one. Part two.")

    def _stream(self, *events):
        self.srv.queue.append({"chunks": [sse(e) for e in events]})

    def test_a_stream_yields_only_text_deltas_and_ends_at_message_stop(self):
        self._stream(
            ("message_start", {"type": "message_start", "message": {"usage": {"input_tokens": 5}}}),
            ("content_block_start", {"type": "content_block_start", "index": 0,
                                     "content_block": {"type": "text", "text": ""}}),
            ("ping", {"type": "ping"}),
            ("content_block_delta", {"type": "content_block_delta", "index": 0,
                                     "delta": {"type": "text_delta", "text": "Hel"}}),
            ("content_block_delta", {"type": "content_block_delta", "index": 0,
                                     "delta": {"type": "thinking_delta", "thinking": "no"}}),
            ("content_block_delta", {"type": "content_block_delta", "index": 0,
                                     "delta": {"type": "text_delta", "text": "lo"}}),
            ("content_block_stop", {"type": "content_block_stop", "index": 0}),
            ("message_delta", {"type": "message_delta", "delta": {"stop_reason": "end_turn"},
                               "usage": {"output_tokens": 2}}),
            ("message_stop", {"type": "message_stop"}))
        self.assertEqual(list(P.iter_chat(self.anthropic(), MSGS)), ["Hel", "lo"])
        body = self.srv.requests[0]["body"]
        self.assertTrue(body["stream"])
        self.assertIn("Runtime note:", body["system"])

    def test_an_error_event_in_a_stream_raises_with_the_mapped_code(self):
        self._stream(
            ("content_block_delta", {"type": "content_block_delta",
                                     "delta": {"type": "text_delta", "text": "a"}}),
            ("error", {"type": "error", "error": {"type": "overloaded_error",
                                                  "message": "Overloaded"}}))
        with self.assertRaises(P.ProviderError) as ctx:
            list(P.iter_chat(self.anthropic(), MSGS))
        self.assertEqual(ctx.exception.code, "server")
        self.assertIn("Overloaded", ctx.exception.message)

    def test_a_refusal_in_message_delta_raises_refused(self):
        self._stream(
            ("message_delta", {"type": "message_delta",
                               "delta": {"stop_reason": "refusal",
                                         "stop_details": {"category": "bio"}}}),
            ("message_stop", {"type": "message_stop"}))
        with self.assertRaises(P.ProviderError) as ctx:
            list(P.iter_chat(self.anthropic(), MSGS))
        self.assertEqual(ctx.exception.code, "refused")
        self.assertIn("bio", ctx.exception.message)

    def test_a_stream_without_message_stop_raises(self):
        self._stream(("content_block_delta", {"type": "content_block_delta",
                                              "delta": {"type": "text_delta", "text": "a"}}))
        with self.assertRaises(P.ProviderError) as ctx:
            list(P.iter_chat(self.anthropic(), MSGS))
        self.assertEqual(ctx.exception.code, "network")

    def test_http_statuses_map_to_the_contract_codes(self):
        cases = {401: "auth", 402: "credits", 403: "blocked", 404: "not_found",
                 400: "bad_request", 413: "bad_request", 422: "bad_request"}
        for status, code in cases.items():
            with self.subTest(status=status):
                self.srv.requests.clear()
                self.srv.queue.append({"status": status, "body": {
                    "type": "error", "error": {"type": "x", "message": "m"}}})
                with self.assertRaises(P.ProviderError) as ctx:
                    P.chat(self.anthropic(), MSGS)
                self.assertEqual(ctx.exception.code, code)
                self.assertEqual(ctx.exception.status, status)
                self.assertEqual(len(self.srv.requests), 1, "never retried")

    def test_server_statuses_map_to_server_and_are_retried_once(self):
        for status in (500, 504, 529):
            with self.subTest(status=status):
                self.srv.requests.clear()
                self.sleeps.clear()
                self.srv.queue.extend([{"status": status, "body": {"type": "error", "error": {
                    "type": "api_error", "message": "boom"}}}] * 2)
                with self.assertRaises(P.ProviderError) as ctx:
                    P.chat(self.anthropic(), MSGS)
                self.assertEqual(ctx.exception.code, "server")
                self.assertEqual(len(self.srv.requests), 2)
                self.assertEqual(self.sleeps, [2.0])

    def test_list_models_follows_has_more_with_after_id(self):
        pages = {None: {"data": [{"id": "claude-opus-5-5", "display_name": "Claude Opus 5.5"}],
                        "has_more": True, "last_id": "claude-opus-5-5"},
                 "claude-opus-5-5": {"data": [{"id": "claude-sonnet-5-5"}], "has_more": False,
                                     "last_id": "claude-sonnet-5-5"}}

        def responder(rec):
            after = rec["path"].partition("after_id=")[2] or None
            return {"body": pages[after]}

        self.srv.responder = responder
        models = P.list_models(self.anthropic())
        self.assertEqual([r["path"] for r in self.srv.requests],
                         ["/v1/models", "/v1/models?after_id=claude-opus-5-5"])
        self.assertEqual(self.srv.requests[0]["headers"]["x-api-key"], API_KEY)
        self.assertEqual(self.srv.requests[0]["headers"]["anthropic-version"], "2026-10-21")
        self.assertEqual(models[0]["label"], "Claude Opus 5.5")
        self.assertEqual(models[1]["label"], "claude-sonnet-5-5")

    def test_list_models_stops_after_five_pages(self):
        counter = {"n": 0}

        def responder(rec):
            counter["n"] += 1
            return {"body": {"data": [{"id": f"m{counter['n']}"}], "has_more": True,
                             "last_id": f"m{counter['n']}"}}

        self.srv.responder = responder
        models = P.list_models(self.anthropic())
        self.assertEqual(len(self.srv.requests), 5)
        self.assertEqual(len(models), 5)


# ------------------------------------------------------------------------------------------
class GatewayRouteTests(ServerCase):
    def test_the_gateway_route_forwards_its_headers_and_uses_chat_completions(self):
        self.srv.queue.append({"body": {"choices": [{"message": {"content": "ok"}}]}})
        out = P.chat(self.gateway(), MSGS, temperature=0.2)
        req = self.srv.requests[0]
        self.assertEqual(req["path"], "/v1/chat/completions")
        self.assertEqual(req["headers"]["authorization"], "Bearer " + CLOUD_TOKEN)
        self.assertEqual(req["headers"]["x-spectranox-machine"], "m-123")
        self.assertEqual(req["headers"]["x-spectranox-version"], "2.0")
        self.assertEqual(req["body"]["temperature"], 0.2)
        self.assertEqual(out["route"], "spectranox")
        self.assertEqual(out["model"], "spectranox-24b")

    def test_gateway_error_statuses_map_to_the_contract_codes(self):
        cases = {401: ("license_inactive", "auth"), 402: ("insufficient_credits", "credits"),
                 403: ("tier_not_allowed", "blocked"), 400: ("bad_request", "bad_request")}
        for status, (gw_code, code) in cases.items():
            with self.subTest(status=status):
                self.srv.requests.clear()
                self.srv.queue.append({"status": status, "body": {
                    "error": {"code": gw_code, "message": "no"}}})
                with self.assertRaises(P.ProviderError) as ctx:
                    P.chat(self.gateway(), MSGS)
                self.assertEqual(ctx.exception.code, code)
                self.assertEqual(len(self.srv.requests), 1)

    def test_gateway_502_and_503_are_server_errors_retried_once(self):
        for status in (502, 503):
            with self.subTest(status=status):
                self.srv.requests.clear()
                self.sleeps.clear()
                self.srv.queue.extend([
                    {"status": status, "body": {"error": {"code": "upstream", "message": "x"}}},
                    {"body": {"choices": [{"message": {"content": "second try"}}]}}])
                out = P.chat(self.gateway(), MSGS)
                self.assertEqual(out["message"]["content"], "second try")
                self.assertEqual(len(self.srv.requests), 2)
                self.assertEqual(self.sleeps, [2.0])


# ------------------------------------------------------------------------------------------
class RetryAndErrorTests(ServerCase):
    def test_a_rate_limit_waits_retry_after_seconds_and_retries_exactly_once(self):
        self.srv.queue.extend([
            {"status": 429, "headers": {"retry-after": "3"}, "body": {"error": {"message": "slow"}}},
            {"body": {"choices": [{"message": {"content": "ok"}}]}}])
        out = P.chat(self.openai(), MSGS)
        self.assertEqual(out["message"]["content"], "ok")
        self.assertEqual(self.sleeps, [3.0])
        self.assertEqual(len(self.srv.requests), 2)

    def test_a_long_retry_after_is_capped_at_ten_seconds_and_a_second_failure_raises(self):
        self.srv.queue.extend([{"status": 429, "headers": {"retry-after": "60"},
                                "body": {"error": {"code": "rate_limited", "message": "x"}}}] * 3)
        with self.assertRaises(P.ProviderError) as ctx:
            P.chat(self.gateway(), MSGS)
        self.assertEqual(ctx.exception.code, "rate")
        self.assertEqual(ctx.exception.retry_after, 60.0)
        self.assertEqual(self.sleeps, [10.0])
        self.assertEqual(len(self.srv.requests), 2)

    def test_retry_after_accepts_an_http_date(self):
        import email.utils as eu
        hdrs = {"retry-after": eu.formatdate(time.time() + 30, usegmt=True)}
        value = P._retry_after(hdrs)
        self.assertTrue(25 <= value <= 31, value)
        self.assertIsNone(P._retry_after({"retry-after": "soon"}))
        self.assertIsNone(P._retry_after({}))

    def test_auth_errors_are_never_retried(self):
        self.srv.queue.append({"status": 401, "body": {"error": {"message": "bad key"}}})
        with self.assertRaises(P.ProviderError) as ctx:
            P.chat(self.openai(), MSGS)
        self.assertEqual(ctx.exception.code, "auth")
        self.assertEqual(len(self.srv.requests), 1)
        self.assertEqual(self.sleeps, [])

    def test_streams_are_never_retried(self):
        self.srv.queue.extend([{"status": 503, "body": {}}, {"chunks": [sse((None, "[DONE]"))]}])
        with self.assertRaises(P.ProviderError) as ctx:
            list(P.iter_chat(self.openai(), MSGS))
        self.assertEqual(ctx.exception.code, "server")
        self.assertEqual(len(self.srv.requests), 1)

    def test_a_refused_connection_is_a_network_error_retried_once(self):
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        with self.assertRaises(P.ProviderError) as ctx:
            P.chat(self.ollama(base_url=f"http://127.0.0.1:{port}"), MSGS)
        self.assertEqual(ctx.exception.code, "network")
        self.assertEqual(self.sleeps, [2.0])

    def test_a_socket_timeout_is_a_timeout_error_and_is_not_retried(self):
        self.srv.queue.append({"delay": 1.5, "body": {}})
        with self.assertRaises(P.ProviderError) as ctx:
            P.chat(self.ollama(), MSGS, timeout=0.3)
        self.assertEqual(ctx.exception.code, "timeout")
        self.assertEqual(self.sleeps, [])

    def test_a_redirect_is_never_followed_so_credentials_do_not_reach_another_host(self):
        other = FakeServer()
        self.addCleanup(other.close)
        self.srv.queue.append({"status": 302, "headers": {"Location": other.url + "/v1/chat/completions"},
                               "body": b""})
        with self.assertRaises(P.ProviderError) as ctx:
            P.chat(self.openai(), MSGS)
        self.assertEqual(ctx.exception.code, "config")
        self.assertEqual(other.requests, [])

    def test_a_reply_that_is_not_json_is_a_server_error(self):
        self.srv.queue.extend([{"body": "<html>hello</html>"}] * 2)
        with self.assertRaises(P.ProviderError) as ctx:
            P.chat(self.openai(), MSGS)
        self.assertEqual(ctx.exception.code, "server")

    def test_a_reply_over_the_size_cap_is_refused(self):
        self.srv.queue.extend([{"body": "x" * 2048}] * 2)
        with mock.patch.object(P, "MAX_BODY_BYTES", 1024):
            with self.assertRaises(P.ProviderError) as ctx:
                P.chat(self.openai(), MSGS)
        self.assertIn("larger", ctx.exception.message)

    def test_no_secret_appears_in_the_exception_message_repr_or_user_text(self):
        cases = ((self.openai(), (OPENAI_KEY,)),
                 (self.gateway(), (CLOUD_TOKEN, "cloudtokenSECRET42", "abcdef0123456789abcdef")))
        for backend, secrets in cases:
            with self.subTest(route=backend["route"]):
                token = backend["headers"]["Authorization"][7:]
                self.srv.queue.append({"status": 401, "body": {"error": {
                    "message": f"Incorrect API key provided: {token}; part {token.split('.')[-1]}"}}})
                with self.assertRaises(P.ProviderError) as ctx:
                    P.chat(backend, MSGS)
                exc = ctx.exception
                for text in (str(exc), repr(exc), exc.message, P.error_text(exc, backend)):
                    for secret in secrets:
                        self.assertNotIn(secret, text)

    def test_anthropic_key_echoed_in_an_error_is_masked(self):
        self.srv.queue.append({"status": 401, "body": {"type": "error", "error": {
            "type": "authentication_error", "message": "invalid x-api-key " + API_KEY}}})
        with self.assertRaises(P.ProviderError) as ctx:
            P.chat(self.anthropic(), MSGS)
        self.assertNotIn(API_KEY, repr(ctx.exception))
        self.assertIn("...wxyz", ctx.exception.message)


# ------------------------------------------------------------------------------------------
class AddressSafetyTests(ServerCase):
    def test_a_scheme_other_than_http_or_https_is_a_config_error(self):
        for url in ("ftp://127.0.0.1/v1", "file:///etc/passwd", "127.0.0.1:11434"):
            with self.subTest(url=url):
                with self.assertRaises(P.ProviderError) as ctx:
                    P.chat(self.openai(base_url=url), MSGS)
                self.assertEqual(ctx.exception.code, "config")

    def test_plain_http_to_a_public_address_is_refused_before_connecting(self):
        with self.assertRaises(P.ProviderError) as ctx:
            P.chat(self.openai(base_url="http://8.8.8.8/v1"), MSGS)
        self.assertEqual(ctx.exception.code, "config")
        self.assertIn("https", ctx.exception.message)

    def test_allow_insecure_permits_plain_http_to_a_host_judged_public(self):
        self.srv.queue.append({"body": {"choices": [{"message": {"content": "ok"}}]}})
        with mock.patch.object(P, "_host_is_private", lambda host: False):
            with self.assertRaises(P.ProviderError) as ctx:
                P.chat(self.openai(), MSGS)
            self.assertEqual(ctx.exception.code, "config")
            self.assertEqual(self.srv.requests, [])
            out = P.chat(self.openai(allow_insecure=True), MSGS)
        self.assertEqual(out["message"]["content"], "ok")

    def test_literal_addresses_and_local_names_are_judged_without_resolving(self):
        with mock.patch.object(P, "_resolve", side_effect=AssertionError("must not resolve")):
            for host in ("127.0.0.1", "10.1.2.3", "192.168.1.5", "172.16.0.9", "::1", "[fe80::1]",
                         "169.254.1.1", "localhost", "ollama", "gpu.local", "box.internal",
                         "nas.lan", "dev.test"):
                with self.subTest(host=host):
                    self.assertTrue(P._host_is_private(host))
            for host in ("8.8.8.8", "1.1.1.1", "2606:4700::1111"):
                with self.subTest(host=host):
                    self.assertFalse(P._host_is_private(host))

    def test_other_names_count_as_private_only_when_every_address_is_private(self):
        with mock.patch.object(P, "_resolve", return_value=["192.168.1.2", "10.0.0.2"]):
            self.assertTrue(P._host_is_private("gpu-box"))
        with mock.patch.object(P, "_resolve", return_value=["192.168.1.2", "93.184.216.34"]):
            self.assertFalse(P._host_is_private("mixed"))
        with mock.patch.object(P, "_resolve", return_value=[]):
            self.assertFalse(P._host_is_private("unresolvable"))

    def test_https_addresses_are_not_resolved(self):
        with mock.patch.object(P, "_resolve", side_effect=AssertionError("must not resolve")):
            self.assertFalse(P._check_url("https://api.example.com/v1", False))

    def test_a_backend_that_is_not_ready_or_has_no_model_is_a_config_error(self):
        for backend in (None, {"ok": False}, self.openai(route="nope"), self.openai(model=""),
                        self.openai(base_url="")):
            with self.subTest(backend=backend):
                with self.assertRaises(P.ProviderError) as ctx:
                    P.chat(backend, MSGS)
                self.assertEqual(ctx.exception.code, "config")


# ------------------------------------------------------------------------------------------
class RuntimeNoteTests(ServerCase):
    def test_a_local_backend_has_no_runtime_note_and_messages_are_sent_unchanged(self):
        self.assertEqual(P.runtime_note(self.ollama()), "")
        self.srv.queue.append({"body": {"message": {"content": "x"}, "done": True}})
        P.chat(self.ollama(), MSGS)
        self.assertEqual(self.srv.requests[0]["body"]["messages"], MSGS)

    def test_the_note_names_the_label_and_follows_the_contract_text(self):
        note = P.runtime_note(self.gateway())
        self.assertEqual(note, (
            "Runtime note: in this session your answers are generated by a remote model service "
            "(Spectranox Cloud), not on this device. If asked where you run or which model "
            "answers, say that plainly. You are still Spectranox Security AI and you follow the "
            "same rules."))

    def test_the_note_is_appended_to_the_system_message_on_the_openai_route(self):
        self.srv.queue.append({"body": {"choices": [{"message": {"content": "x"}}]}})
        P.chat(self.openai(), MSGS)
        msgs = self.srv.requests[0]["body"]["messages"]
        self.assertEqual(msgs[0], {"role": "system", "content": "You are Spectranox.\n\n"
                                   + P.runtime_note(self.openai())})
        self.assertEqual(msgs[1:], MSGS[1:])

    def test_the_note_becomes_the_system_message_when_there_is_none_even_when_streaming(self):
        self.srv.queue.append({"chunks": [sse((None, "[DONE]"))]})
        list(P.iter_chat(self.gateway(), [{"role": "user", "content": "hi"}]))
        msgs = self.srv.requests[0]["body"]["messages"]
        self.assertEqual(msgs[0], {"role": "system", "content": P.runtime_note(self.gateway())})
        self.assertEqual(msgs[1], {"role": "user", "content": "hi"})

    def test_a_remote_ollama_server_also_gets_the_note(self):
        self.srv.queue.append({"chunks": [ndjson({"message": {"content": "x"}, "done": True})]})
        list(P.iter_chat(self.ollama(local=False, label="Lab GPU"), MSGS))
        system = self.srv.requests[0]["body"]["messages"][0]["content"]
        self.assertIn("(Lab GPU)", system)


# ------------------------------------------------------------------------------------------
class TestAndErrorTextTests(ServerCase):
    def test_test_reports_success_with_latency_and_model_count(self):
        self.srv.queue.append({"body": {"models": [{"name": "spectranox-security-ai:latest"}]}})
        out = P.test(self.ollama())
        self.assertTrue(out["ok"])
        self.assertEqual(out["models"], 1)
        self.assertIsNone(out["code"])
        self.assertIsInstance(out["latency_ms"], int)
        self.assertNotIn("not on that server", out["detail"])

    def test_test_mentions_a_selected_model_the_server_does_not_have(self):
        self.srv.queue.append({"body": {"data": [{"id": "other"}]}})
        out = P.test(self.openai())
        self.assertTrue(out["ok"])
        self.assertIn("qwen2.5-7b is not on that server", out["detail"])

    def test_test_reports_failure_with_the_code_and_a_plain_sentence(self):
        self.srv.queue.append({"status": 401, "body": {"type": "error", "error": {
            "type": "authentication_error", "message": "bad " + API_KEY}}})
        out = P.test(self.anthropic())
        self.assertFalse(out["ok"])
        self.assertEqual(out["code"], "auth")
        self.assertIsNone(out["models"])
        self.assertNotIn(API_KEY, out["detail"])
        self.assertIn("API key", out["detail"])

    def test_test_never_raises_even_for_a_broken_backend(self):
        # A backend dict with almost nothing in it: the answer is a dict whatever happens. (With no
        # address it tries the engine on this machine, which may or may not be running.)
        self.assertIn("ok", P.test({"route": "ollama"}))
        dead = socket.socket()
        dead.bind(("127.0.0.1", 0))
        port = dead.getsockname()[1]
        dead.close()                                             # nothing listens on this port now
        out = P.test({"route": "ollama", "base_url": f"http://127.0.0.1:{port}"})
        self.assertFalse(out["ok"])
        out = P.test(None)
        self.assertFalse(out["ok"])
        self.assertEqual(out["code"], "config")

    def test_error_text_gives_one_plain_sentence_for_every_code(self):
        backend = self.openai()
        for code in P.ERROR_CODES:
            with self.subTest(code=code):
                text = P.error_text(P.ProviderError(code, "x " + OPENAI_KEY), backend)
                self.assertTrue(text.endswith("."), text)
                self.assertEqual(text.count(". "), 0, text)
                self.assertNotIn("Traceback", text)
                self.assertNotIn(OPENAI_KEY, text)
        self.assertIn("seconds", P.error_text(P.ProviderError("rate", retry_after=12.0)))
        # No host name in the sentence: for Spectranox Cloud it is the name of Spectranox's own
        # server (test_spectranox_control_plain_errors.py has the cases one by one).
        self.assertNotIn("127.0.0.1", P.error_text(P.ProviderError("network"), backend))
        # The engine of this OS has no address a person could check; another server on the
        # local network has one.
        self.assertIn("The AI on this computer is not answering", P.error_text(P.ProviderError("network"),
                                                                              self.ollama()))
        self.assertIn("local AI server", P.error_text(P.ProviderError("network"),
                                                      self.ollama(provider="local_server")))
        self.assertIn("unexpectedly", P.error_text(ValueError("boom " + OPENAI_KEY)))
        self.assertNotIn(OPENAI_KEY, P.error_text(ValueError("boom " + OPENAI_KEY)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
