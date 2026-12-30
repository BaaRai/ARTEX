"""Model-based desktop planning with input localization and bounded execution."""
import json
import os
from pathlib import Path
import re
import subprocess
import time
import unicodedata
import urllib.parse
import urllib.request

MODEL = "spectranox-desktop:4k"
ACTIONS = ("open_app", "visit", "search", "play", "clarify", "other")
DETAILS = "What name or search terms should I use? Enter the missing details or /cancel."

# What a user may see when something does not work (docs/ERROR-MESSAGES.md): fixed plain
# sentences. Python's own error text, the AI's address and the model's file name go to the
# root-only detail log through _detail(), never to the terminal.
MSG_BAD_EXAMPLES = ("The examples file could not be read. Each line must be one JSON object with request "
                    "and plan.")
MSG_NO_MODEL = "The desktop helper's AI model is not installed on this computer."
MSG_READY = "Desktop helper ready."
MSG_NOT_OPENED = "That could not be opened. The program may not be installed."
MSG_NOT_DONE = "That desktop request could not be completed. Nothing more was done. Please try again."
MSG_BAD_PLAN = "The AI gave an answer the desktop helper could not use. Nothing ran. Please try again."
_GUARD = []


class Said(ValueError):
    """A sentence written for the user: only such a text is shown as it is."""


def _detail(code, detail=""):
    """Keep the detail of a fault for root. Never raises, never prints."""
    try:
        if not _GUARD:
            import importlib.util
            found = None
            for folder in ("/usr/local/lib/spectranox", str(Path(__file__).resolve().parent)):
                candidate = Path(folder) / "spectranox_guard.py"
                if candidate.is_file():
                    spec = importlib.util.spec_from_file_location("spectranox_guard", candidate)
                    found = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(found)
                    break
            _GUARD.append(found)
        if _GUARD[0] is not None:
            _GUARD[0].detail_log("desktop", code, detail)
    except Exception:
        pass


def validate(plan):
    if not isinstance(plan, dict) or set(plan) != {"action", "value"}:
        raise ValueError("Expected one action and one value.")
    a, v = plan["action"], plan["value"]
    if a not in ACTIONS or not isinstance(v, str) or not v.isprintable() or len(v) > 180:
        raise ValueError("Invalid desktop plan.")
    if (a in ("other", "clarify")) != (not v.strip()):
        raise ValueError("Missing or unexpected target.")
    return {"action": a, "value": v.strip()}


def _unique_fields(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError("Duplicate fields in model response.")
    return dict(pairs)


def predict(host, request, model=MODEL, demos=(), *, cpu=False):
    if not 0 < len(request.strip()) <= 360 or not request.isprintable():
        raise Said("Please enter one short desktop request.")
    messages = []
    for row in demos:
        messages.extend([{"role": "user", "content": row["request"]},
                         {"role": "assistant", "content": json.dumps(validate(row["plan"]), separators=(",", ":"))}])
    messages.append({"role": "user", "content": request})
    payload = dict(model=model, messages=messages, stream=False, keep_alive="30m",
                   options=dict(temperature=0, num_predict=96, num_ctx=1024, seed=41))
    if cpu or os.environ.get("SPECTRANOX_DESKTOP_CPU") == "1":
        payload["options"].update(num_gpu=0, num_thread=3)
        payload["keep_alive"] = "90s"
    req = urllib.request.Request(host.rstrip("/") + "/api/chat", data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as res:
        raw = res.read(65537)
    try:
        if len(raw) > 65536:
            raise ValueError
        reply = json.loads(raw, object_pairs_hook=_unique_fields)
        message = reply.get("message") if isinstance(reply, dict) else None
        content = message.get("content") if isinstance(message, dict) else None
        if not isinstance(content, str) or reply.get("done") is False or reply.get("error"):
            raise ValueError
        return validate(json.loads(content, object_pairs_hook=_unique_fields))
    except (ValueError, RecursionError) as exc:
        raise Said(MSG_BAD_PLAN) from exc


def load_examples(path):
    """Optional operator-curated demonstrations. Parsed strictly as data."""
    examples = []
    if path:
        with Path(path).open(encoding="utf-8-sig") as source:
            for line in source:
                if not line.strip():
                    continue
                item = json.loads(line)
                if not isinstance(item, dict) or set(item) != {"request", "plan"}:
                    raise ValueError("Every example needs request and plan.")
                request = item["request"]
                if not isinstance(request, str) or not 0 < len(request) <= 360 or not request.isprintable():
                    raise ValueError("Invalid example request.")
                examples.append({"request": request, "plan": validate(item["plan"])})
    return examples


def nearest(examples, request):
    def words(s):
        return set(re.findall(r"\w+", s.casefold()))
    query = words(request)
    def rank(item):
        terms = words(item["request"])
        return len(terms & query) / max(1, len(terms | query))
    relevant = sorted((e for e in examples if rank(e) >= 0.24), key=rank, reverse=True)
    return relevant[:3]


def cancelled(text, pending):
    """Only complete cancellation utterances count. Song titles may contain 'stop'."""
    text = " ".join(re.sub(r"[.,!?;:।]+", " ", text.casefold().replace("’", "'")).split())
    if pending and text in ("no", "stop", "no thanks", "no thank you", "nevermind"):
        return True
    return bool(re.fullmatch(
        r"(?:(?:actually|please|sorry|no|wait|ok|on second thought|just|hold on|let's|nahi|ab|"
        r"rehne do|laisse tomber|i(?:'ve| have)? changed my mind) )*"
        r"(?:/cancel|cancel(?: (?:it|that|this|everything|kar do|karo|(?:(?:my|the|this|that) )?"
        r"(?:(?:last|previous|current) )?(?:request|command|action)))?|never ?mind|"
        r"(?:forget|scratch|drop|skip) (?:it|that|this)(?: request| command)?|call (?:it|that) off|"
        r"(?:don't|do not) (?:(?:open|run|do) anything|proceed|continue)|i(?:'ve| have)? changed my mind|"
        r"rehne do|रहने दो|laisse tomber|annule(?: ma demande)?|cancelar|cancela(?: eso)?|abbrechen)"
        r"(?: please| thanks| entirely)?", text))


QUOTED = re.compile(r'''"([^"]+)"|“([^”]+)”|«([^»]+)»|‘([^’]+)’|(?<!\w)'([^']+)'(?!\w)''')


def unsupported(text):
    """Veto negation, descriptions and unsupported controls before planning."""
    text = QUOTED.sub("quoted", text.casefold()).replace("’", "'")
    lead = re.sub(r"^(?:(?:please|actually|hey|can you|could you|would you)[, ]+)+", "", text)
    return bool(re.match(r"^(?:my |our |the |he |she |they |someone )[^,;]*\b"
                         r"(?:said|told|asked|suggested|wrote|wanted|recommended)\b", lead)
        or re.search(r"\b(?:said|says?|told|wrote|reads?|means?|translate|if i|suppose i)\b"
                          r".*\bquoted\b", lead)
        or re.match(
        r"(?:don'?t|do not|never|not asking|no need to|stop|pause|mute|unmute|close|quit|"
        r"i (?:was|used to|already)|i(?:'m| am) trying to remember|"
        r"(?:change|set|switch|make)\b.*\b(?:default|settings?|layout|wallpaper|background|volume)|"
        r"(?:find out|check|show)\b.*\bon (?:my|this) (?:computer|machine|device))\b", lead)
        or re.match(r"^(?!.*\b(?:play|open|search|look up|find|google)\b).+\b(?:is my favou?rite|"
                    r"ist (?:schon |bereits )?(?:offen|geöffnet))\b", text))


# Localized sentence frames preserve original names, including scripts that the
# model sometimes translates. The model still chooses the action. No frame has
# an executable, plan, or answer to a particular request.
LOCALIZATION = (
    (r"(.+?) open (?:chey|cheyyi|cheyi|cheyyandi)(?: please)?", "open {}"),
    (r"(?:यूट्यूब पर |youtube (?:pe|par|lo) )?(.+?) (?:चलाओ|बजाओ|baja do|chala do|"
     r"(?:paata |pata )?(?:play cheyyi|play cheyi)|pettu)", "play {} on youtube"),
    (r"(?:गूगल पर |google (?:pe|par|lo) )?(.+?) (?:खोजो|ढूंढो|dhundo|vethuku|vetuku|search cheyyi)",
     "search the web for {}"),
)
GENERIC_TERMS = {"oka paata": "a song", "oka pata": "a song", "oka song": "a song",
                 "ek gaana": "a song", "एक गाना": "a song", "गाना": "a song"}
APP_LABELS = {
    "editor": "text editor", "web browser": "browser", "files": "file manager",
    "calculatrice": "calculator", "calculadora": "calculator", "taschenrechner": "calculator",
    "editor de texto": "text editor", "éditeur de texte": "text editor", "texteditor": "text editor",
    "dateimanager": "file manager", "gestor de archivos": "file manager",
    "gestionnaire de fichiers": "file manager", "navigateur": "browser", "navegador": "browser",
}


def localized(text):
    for pattern, template in LOCALIZATION:
        match = re.fullmatch(pattern, text.rstrip(" .!?।"), re.I)
        if match:
            name = match[1].strip()
            if template == "open {}":
                return template.format(name), None
            generic = GENERIC_TERMS.get(name.casefold())
            if generic:
                return template.format(generic), None
            return template.format("Solara Dream"), name
    return text, None


REFERENCE_EXAMPLES = [
    {"request": "would you mind playing the song satellite?", "plan": {"action": "play", "value": "satellite"}},
    {"request": "please start the other program", "plan": {"action": "clarify", "value": ""}},
    {"request": "play some music please", "plan": {"action": "clarify", "value": ""}},
    {"request": "how does an app work?", "plan": {"action": "other", "value": ""}},
]


def resolve_request(url, request, pending, examples):
    """Use one unanswered question as context. Never retain a completed plan."""
    def infer(text):
        normalized, name = localized(text)
        plan = predict(url, normalized, demos=nearest(examples, normalized))
        if name:
            if plan["action"] not in ("play", "search") or plan["value"].casefold() != "solara dream":
                return dict(action="clarify", value="")
            return validate(dict(plan, value=name))
        return plan

    def quoted(value):
        return re.search(r"(?<!\w)" + re.escape(value) + r"(?!\w)", request, re.I)

    if not 0 < len(request.strip()) <= 360 or not request.isprintable():
        raise Said("Please enter one short desktop request.")
    # A negated first clause may have an explicit alternative. Never plan
    # the rejected part, even when the user is answering a pending question.
    alternative = re.match(r"^(?:please )?(?:do not|don't|don’t)\b[^,;]+[,;]\s*"
                           r"(?:just|instead|but)\s+(.+)$", request, re.I)
    if alternative and not QUOTED.search(request):
        request, pending = alternative[1], None
    if unsupported(request):
        return dict(action="other", value="")
    plan = infer(f"{pending}: {request}" if pending else request)
    if not pending and plan["action"] in ("clarify", "other"):
        # Retry uncertain requests with a close reference. Do not supply
        # unrelated demonstrations for short, underspecified utterances.
        refs = nearest(REFERENCE_EXAMPLES, request)
        if refs and len(set(request.casefold().split()) & set(refs[0]["request"].split())) >= 3:
            plan = predict(url, request, demos=refs[:1])
    if pending and plan["action"] in ("clarify", "other"):
        # A complete new instruction can replace the pending one.
        fresh = infer(request)
        if fresh["action"] not in ("clarify", "other"):
            plan = fresh
    if plan["action"] == "open_app":
        plan["value"] = APP_LABELS.get(plan["value"].casefold(), plan["value"])
    if plan["action"] == "visit":
        # Only normalize explicit URLs when the model picked that same site.
        host = plan["value"].lower().removeprefix("https://").removeprefix("www.").strip("./")
        # Preserve an explicitly typed subdomain if the planner shortened
        # it to the parent domain. Never substitute a different domain.
        addresses = typed_addresses(request)
        if len(addresses) == 1:
            typed = re.sub(r"^(?:https?://)?(?:www\.)?", "", addresses[0]).removesuffix("/")
            if typed.endswith("." + host) and re.fullmatch(r"[a-z0-9.-]+", typed):
                host = typed
        plan = dict(plan, value=host)
    if plan["action"] in ("play", "search"):
        # Use the speaker's spelling, punctuation and capitalization. A single
        # quoted target is less ambiguous than a translated model extraction.
        spans = [m[m.lastindex].strip() for m in QUOTED.finditer(request)]
        if len(spans) == 1 and spans[0]:
            return validate(dict(plan, value=spans[0]))
        if len(spans) > 1:
            return dict(action="clarify", value="")
        # Keep the model's extraction when it is grounded in the user's words.
        # Preserve bare titles on follow-up, including a suffix like "song".
        value = plan["value"]
        if pending and (not quoted(value) or
                        request.casefold().startswith(value.casefold() + " ")):
            plan = validate(dict(plan, value=request))
        elif not pending and not quoted(value):
            # A second extraction with a short example can recover misspelled
            # names. Never launch a search for an invented title.
            example = {"request": ("Play Solara Dream on YouTube" if plan["action"] == "play"
                                   else "Search for Solara Dream"),
                       "plan": {"action": plan["action"], "value": "solara dream"}}
            retry = predict(url, request, demos=[example])
            if retry["action"] != plan["action"] or not quoted(retry["value"]):
                return dict(action="clarify", value="")
            plan = retry
    return plan


# A capability list is independent of the language model. No generated executable,
# command string, option, local path, shell, or unrecognized tool can run here.
APPS = {
    "browser": ("firefox-esr", "firefox"),
    "firefox": ("firefox-esr", "firefox"),
    "firefox esr": ("firefox-esr",),
    "calculator": ("galculator", "gnome-calculator", "mate-calc", "kcalc", "xcalc"),
    "text editor": ("mousepad", "gedit", "kate"),
    "file manager": ("thunar", "nautilus", "dolphin"),
    "calendar": ("orage", "gnome-calendar"),
    "vlc": ("vlc",),
    "music player": ("parole", "vlc"),
    "image viewer": ("ristretto", "eog"),
    "document viewer": ("atril", "evince"),
    "mousepad": ("mousepad",),
    "thunar": ("thunar",),
    "chromium": ("chromium",),
    "video player": ("parole", "vlc"),
    "libreoffice": ("libreoffice",),
    "libreoffice writer": ("lowriter",),
    "clock": ("gnome-clocks", "xclock"),
    "krita": ("krita",),
    "audacity": ("audacity",),
    "thunderbird": ("thunderbird",),
    "gimp": ("gimp",),
    "paint": ("drawing", "pinta", "kolourpaint"),
}


def _close_brand(word, brand):
    """Accept a one-letter omission in a long brand, never in a typed address."""
    return word == brand or (len(brand) >= 6 and len(word) == len(brand) - 1 and
                            any(brand[:i] + brand[i+1:] == word for i in range(len(brand))))


def typed_addresses(text):
    return [word.strip("()[]<>\"'.,!?") for word in text.casefold().split()
            if re.search(r"\w\.\w|://|@", word)]


def target_url(action, value, request):
    if action == "visit":
        host = value.lower().removeprefix("https://").removeprefix("www.").removesuffix("/")
        if not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}", host):
            raise ValueError("Please give a public website name, without a path.")
        # Reject invented destinations. For named sites allow only known public domains.
        known = {"youtube.com", "google.com", "wikipedia.org", "reddit.com", "spotify.com",
                 "github.com", "netflix.com", "vimeo.com", "bbc.com", "duckduckgo.com",
                 "instagram.com", "stackoverflow.com", "pinterest.com", "linkedin.com"}
        text = request.casefold()
        addresses = typed_addresses(text)
        if addresses:
            # An explicit address takes precedence over any similar brand.
            exact = r"(?:https?://)?(?:www\.)?" + re.escape(host) + r"/?"
            if len(addresses) != 1 or not re.fullmatch(exact, addresses[0]):
                raise ValueError("Please give one exact website address, without a path.")
        elif host in known:
            brand = host.split(".")[0]
            names = {"यूट्यूब": "youtube", "गूगल": "google", "wikipédia": "wikipedia"}
            words = [names.get(w, w) for w in re.findall(r"[^\s.,!?/():]+", text)]
            if not any(_close_brand(w, brand) for w in words + [a+b for a,b in zip(words, words[1:])]):
                raise ValueError("Please include the exact website address in your request.")
        else:
            raise ValueError("Please include the exact website address in your request.")
        return "https://" + host + "/"
    if action == "search":
        return "https://www.google.com/search?" + urllib.parse.urlencode({"q": value})
    if action == "play":
        return "https://www.youtube.com/results?" + urllib.parse.urlencode({"search_query": value})
    if action == "open_app":
        return None
    raise ValueError("Unsupported action.")


def video_id(url):
    parsed = urllib.parse.urlsplit(url)
    if (parsed.scheme != "https" or parsed.netloc != "www.youtube.com" or parsed.path != "/watch"):
        return None
    value = urllib.parse.parse_qs(parsed.query).get("v", [""])[0]
    return value if re.fullmatch(r"[\w-]{11}", value, flags=re.ASCII) else None


def matches_title(query, title):
    """Only click a regular result whose title shares meaningful search words."""
    def tokens(value):
        # Keep combining marks with their base character in Indic scripts.
        value = unicodedata.normalize("NFC", value.casefold())
        return "".join(c if c.isalnum() or unicodedata.category(c).startswith("M")
                       else " " for c in value).split()
    phrase = tokens(query)
    terms = set(phrase)
    important = terms - set("the a an and of by music video videos songs song movie official lyrics audio".split())
    words = tokens(title)
    if not important:
        return bool(terms) and any(words[i:i+len(phrase)] == phrase for i in range(len(words)))
    return len(important.intersection(words)) >= len(important)*0.6


class MusicWindow:
    """One visible, isolated Firefox window. Never attach to the user's other tabs."""
    def __init__(self):
        self.driver = None
        self.selected = None

    def close(self):
        driver, self.driver, self.selected = self.driver, None, None
        if driver:
            try:
                driver.quit()
            except Exception:
                pass  # The user may have already closed the player.

    def _open(self, binary):
        from selenium import webdriver
        from selenium.webdriver.firefox.service import Service
        from selenium.common.exceptions import WebDriverException
        if self.driver:
            try:
                if self.driver.window_handles:
                    self.driver.switch_to.window(self.driver.current_window_handle)
                    return
            except WebDriverException:
                pass
            self.close()
        options = webdriver.FirefoxOptions()
        options.binary_location = binary
        options.page_load_strategy = "eager"
        self.driver = webdriver.Firefox(service=Service("/usr/bin/geckodriver"), options=options)
        self.driver.set_page_load_timeout(25)

    def play(self, binary, url, query, guard):
        if not os.access("/usr/bin/geckodriver", os.X_OK):
            return None
        try:
            from selenium.common.exceptions import WebDriverException
            self._open(binary)
        except (ImportError, OSError):
            return None
        except WebDriverException:
            self.close()
            return None
        self.selected = None
        try:
            self.driver.get(url)
            return self._choose(query, guard)
        except WebDriverException:
            return "Firefox didn't finish opening the video. Check the player window. Playback isn't confirmed."

    def _choose(self, query, guard):
        from selenium.common.exceptions import StaleElementReferenceException
        deadline = time.monotonic() + 18
        while time.monotonic() < deadline:
            time.sleep(0.5)
            page = urllib.parse.urlsplit(self.driver.current_url)
            if (page.scheme != "https" or page.netloc != "www.youtube.com" or page.path != "/results"
                    or urllib.parse.parse_qs(page.query).get("search_query") != [query]):
                return "YouTube redirected the search. Please check the Firefox window."
            try:
                links = self.driver.find_elements("css selector", "ytd-video-renderer a#video-title")
                for link in links[:10]:
                    title = " ".join(link.text.split())
                    if not title or not matches_title(query, title) or not link.is_displayed():
                        continue
                    target = link.get_attribute("href") or ""
                    vid = video_id(target)
                    if not vid:
                        continue
                    # Request just the approved video. Discard autoplay playlists and
                    # tracking parameters. Check exactly the URL we will navigate to.
                    watch = f"https://www.youtube.com/watch?v={vid}"
                    mode, reason = guard.evaluate_action("browser_open_and_study", {"urls": [watch]}, initiator="ai")
                    if mode == "deny":
                        return "The video link is not allowed. " + reason
                    self.driver.get(watch)
                    self.selected = vid
                    return self._verify(title)
                if len(links) >= 6 and links[0].text:
                    break
            except StaleElementReferenceException:
                continue  # YouTube replaces search rows during initial rendering.
        return "I couldn't confirm a matching video. The search is open for you to choose."

    def _verify(self, title):
        from selenium.common.exceptions import StaleElementReferenceException
        until = time.monotonic() + 50
        previous = None
        ad = False
        started = set()
        saw_target = False
        while time.monotonic() < until:
            time.sleep(0.6)
            if video_id(self.driver.current_url) != self.selected:
                if saw_target:
                    return "The video changed. Playback of the requested title isn't confirmed."
                continue
            saw_target = True
            try:
                players = self.driver.find_elements("css selector", "#movie_player")
                if not players:
                    continue
                ad = "ad-showing" in (players[0].get_attribute("class") or "")
                videos = players[0].find_elements("css selector", "video.html5-main-video")
                # Firefox may require a real click to begin, even for pre-roll.
                # Start a paused player once per phase. Don't skip or count ads.
                if videos and not videos[0].get_property("paused"):
                    started.add(ad)
                elif ad not in started and videos:
                    buttons = players[0].find_elements("css selector",
                        "button.ytp-large-play-button, button.ytp-play-button")
                    button = next((b for b in buttons if b.is_displayed() and b.is_enabled()), None)
                    if button and videos[0].get_property("paused"):
                        button.click()
                        started.add(ad)
                if ad or not videos or videos[0].get_property("paused"):
                    previous = None
                    continue
                now = videos[0].get_property("currentTime")
                if not isinstance(now, (int, float)):
                    previous = None
                    continue
                if previous is not None and now > previous + 0.1:
                    return "Playing " + title[:140]
                previous = now
            except StaleElementReferenceException:
                previous = None
        if ad:
            return "YouTube is showing an ad. The requested video hasn't started yet."
        return "I selected the video but couldn't verify playback. Check Firefox for a prompt or a Play button."


def execute(plan, request, guard, confirm, player=None):
    """One bounded, explicitly approved Linux desktop operation."""
    plan = validate(plan)
    a, v = plan["action"], plan["value"]
    if a == "clarify":
        return DETAILS
    if a == "other":
        return "No supported desktop action identified. Nothing ran."
    url = target_url(a, v, request)
    app = v.casefold() if a == "open_app" else "browser"
    candidates = APPS.get(app, ())
    if not candidates:
        return "That app is not in the desktop capability list. Nothing ran."
    binary = next((f"/usr/bin/{x}" for x in candidates if os.access(f"/usr/bin/{x}", os.X_OK)), None)
    if not binary:
        return f"No installed launcher found for {app}."
    if os.name != "posix" or os.geteuid() == 0:
        return "Use a regular Linux desktop account to launch applications."
    executable = Path(binary).name
    details = {"app": executable}
    checks = [("open_app", {"app": app}), ("open_app", {"app": executable})]
    if url:
        details["url"] = url
        checks.append(("browser_open_and_study", {"urls": [url]}))
    for tool, args in checks:
        mode, reason = guard.evaluate_action(tool, args, initiator="ai")
        if mode == "deny":
            guard.log_audit("DENY", tool, args, "ai", reason)
            return "Not allowed. " + reason
    # Confirm the complete plan once, even with a permissive policy. The URL
    # check uses the existing browser policy but never reads page contents.
    if a == "play" and player:
        print(f'Open Firefox, search YouTube for "{v}" and play the first matching video?')
    elif url:
        print("Open in Firefox:", url)
    else:
        print("Open", app + "?")
    declined = False
    def approve(*_):
        nonlocal declined
        declined = not confirm("Approve this launch? [y/N] ")
        return not declined
    if guard.evaluate_action("open_app", details, initiator="ai")[0] == "allow" and not approve():
        guard.log_audit("ASK_DENIED", "open_app", details, "ai", "Desktop request declined")
        return "Cancelled. Nothing ran."
    allowed, reason = guard.authorize_action("open_app", details, initiator="ai",
                                             confirm_fn=approve)
    if not allowed:
        return "Cancelled. Nothing ran." if declined else "Not allowed. " + reason
    if a == "play" and player:
        print("Looking for a match in Firefox...", flush=True)
        outcome = player.play(binary, url, v, guard)
        if outcome is not None:
            return outcome
        print("Automatic playback is unavailable here. Opening the search instead.")
    argv = [binary] + (["--new-tab", url] if url else [])
    try:
        process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, start_new_session=True)
    except OSError as exc:
        _detail("not_started", f"{' '.join(argv)} could not be started: {type(exc).__name__}: {exc}")
        return MSG_NOT_OPENED
    try:
        code = process.wait(timeout=0.65)
        if code:
            _detail("not_started", f"{' '.join(argv)} ended at once with exit code {code}")
            return MSG_NOT_OPENED
    except subprocess.TimeoutExpired:
        pass
    return (("Sent the page to Firefox." if url else f"Started {app}.")
            if a != "play" else "YouTube search requested. Select a result to play.")


def session(host, guard, detect, unavailable, failure, examples_path=None, preview=False):
    try:
        examples = load_examples(examples_path)
    except (ValueError, OSError) as exc:
        _detail("bad_examples", f"the examples file {examples_path}: {type(exc).__name__}: {exc}")
        print(MSG_BAD_EXAMPLES)
        return 1
    def refresh():
        url, models, _ = detect(host)
        if not url:
            print(unavailable(None))
        elif MODEL not in models:
            _detail("no_model", f"the desktop model {MODEL} is not on the AI server at {url}")
            print(MSG_NO_MODEL)
        else:
            print(MSG_READY)
            return url
        return None

    print("Spectranox Desktop  |  /status  /cancel  /stop  /exit  |  " + ("preview only" if preview else "approval required"))
    url = refresh()
    player = MusicWindow()
    pending = None
    while True:
        try:
            request = input("details> " if pending else "desktop> ").strip()
            if request in ("/exit", "/quit"):
                player.close()
                return 0
            if request == "/stop":
                pending = None
                player.close()
                print("Stopped the desktop music session.")
                continue
            if cancelled(request, pending):
                pending = None
                print("Cancelled. Nothing ran.")
                continue
            if request == "/status":
                url = refresh()
                continue
            if not request:
                continue
            previous, pending = pending, None
            if request.startswith("/"):
                print("Available commands: /status, /cancel, /stop, /exit")
                continue
            if not url:
                url = refresh()
                if not url:
                    continue
            ok, reason = guard.check_user_prompt(request)
            if ok and previous:
                ok, reason = guard.check_user_prompt(f"{previous}: {request}")
            if not ok:
                print("Not allowed.", reason)
                continue
            try:
                plan = resolve_request(url, request, previous, examples)
            except OSError as exc:
                print(failure(exc))
                url = None
                continue
            if preview:
                print("Plan:", json.dumps(plan, ensure_ascii=True))
            if plan["action"] == "clarify":
                if previous:
                    print("I couldn't resolve those details. Please give the whole request in one sentence.")
                else:
                    pending = request
                    print(DETAILS)
            elif not preview:
                print(execute(plan, request, guard, lambda q: input(q).strip().lower() in ("y", "yes"), player))
        except (EOFError, KeyboardInterrupt):
            player.close()
            print()
            return 0
        except Said as exc:
            print(str(exc))
        except (ValueError, OSError) as exc:
            _detail("not_done", f"a desktop request failed: {type(exc).__name__}: {exc}")
            print(MSG_NOT_DONE)
