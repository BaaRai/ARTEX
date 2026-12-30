"""Build reproducible labeled data. Templates are for training only, never runtime dispatch."""
from collections import Counter
import json
from pathlib import Path
import random
import re
from desktop_examples import examples
from desktop_planner import validate

ROOT = Path(__file__).resolve().parent
COUNTS = dict(open_app=640, visit=680, search=620, play=750, clarify=660, other=650)


def key(text):
    return re.sub(r"[\W_]", "", text.casefold())


def read(path):
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        if line.strip():
            yield json.loads(line)


def build():
    rng = random.Random(24819)
    held = {key(x["request"]) for f in ("desktop_eval.jsonl","desktop_challenge.jsonl")
            for x in read(ROOT / f)}
    seen = set(held)
    rows, counts = [], Counter()
    def add(text, action, target=""):
        text = " ".join(text.split())
        if key(text) in seen or counts[action] == COUNTS[action]:
            return
        plan = validate(dict(action=action, value=target.lower()))
        rows.append(dict(request=text, plan=plan))
        counts[action] += 1
        seen.add(key(text))
    for row in examples():
        add(row["request"],row["plan"]["action"],row["plan"]["value"])

    def fill(action, patterns, things, wrappers=True, limit=None):
        candidates = []
        for item in things:
            term, target = item if isinstance(item,tuple) else (item,item)
            for template in patterns.split("|"):
                text = template.replace("{}",term)
                candidates.append((text, target if action not in ("other","clarify") else ""))
        rng.shuffle(candidates)
        for text,target in candidates:
            if counts[action] >= (limit or COUNTS[action]):
                break
            if wrappers and rng.random()<0.43:
                text = rng.choice(["please {}","hey can you {}?","{} please","could you {} now?",
                                   "would you {} for me?","{} thanks","{} if you can","{} right now",
                                   "can u {}","{} for me please","{} on my desktop","{} pls"]).format(text)
            if rng.random()<0.22:
                text = text[0].upper()+text[1:]
            if rng.random()<0.09:
                # Perturb the verb, keeping the labeled target intact.
                words = text.split()
                for i,word in enumerate(words):
                    if len(word)>3 and word.casefold() not in term.casefold():
                        words[i]=word[:1]+word[2]+word[1]+word[3:]
                        break
                text=" ".join(words)
            add(text,action,target)
    apps = ("calculator|browser|firefox|firefox esr|chrome|chromium|calendar|text editor|file manager|"
            "vlc|notepad|photo viewer|mail|music player|inkscape|gimp|thunderbird|libreoffice|"
            "writer|spreadsheet|clock|camera|paint|document viewer|pdf viewer|mousepad|thunar|"
            "settings|maps|gedit|audacity|blender|word processor|drawing app|contacts|video player|"
            "notes|weather|sound recorder|system monitor|image viewer|dictionary").split("|")
    fill("open_app",
         "launch {}|open {}|start up {}|load up {}|run {}|open the {} app|switch to {}|"
         "pull up the {}|start my {}|bring {} to the front|let me use {}|fire up {}|get me {}|"
         "launch the program {}|get {} going|show me the {} window|open up {} for me|"
         "open {} on this computer|start {} in a new window|{} please|bring up {} now|"
         "open the {} for a minute|I want to use {}|I need {} open|let's start {}|"
         "launch {} so I can work|i'd like {} on screen|pop open {}|can we launch {}",
         apps+[("internet browser","browser"),("web browser","browser"),("a browser","browser")])
    brands = dict(youtube="youtube.com",google="google.com",wikipedia="wikipedia.org",reddit="reddit.com",
                  netflix="netflix.com",github="github.com",bbc="bbc.com",vimeo="vimeo.com",
                  twitch="twitch.tv",spotify="spotify.com",linkedin="linkedin.com",instagram="instagram.com",
                  duckduckgo="duckduckgo.com",pinterest="pinterest.com",amazon="amazon.com",
                  **{"google maps":"maps.google.com","google drive":"drive.google.com",
                     "khan academy":"khanacademy.org","internet archive":"archive.org",
                     "stack overflow":"stackoverflow.com","gmail":"mail.google.com"})
    hosts = list(brands.values())+("python.org|gnu.org|w3.org|iana.org|nytimes.com|"
        "news.example.org|openstreetmap.org|example.net|weather.gov|mozilla.org|rust-lang.org|"
        "docs.python.org|museum.example.com|books.example.net|wikimedia.org|mit.edu|euronews.com|"
        "arxiv.org|example.co.uk|photos.example.org|archive.org|debian.org|pypi.org").split("|")
    websites=list(brands.items())+hosts+[(prefix+h+"/",h)
        for h in hosts if h.count(".")==1 for prefix in ("https://www.","https://","www.")]
    fill("visit",
        "open {}|go to {}|browse {}|visit {}|take me to {}|load {}|open browser and go to {}|"
        "show {} in firefox|bring up {} in a tab|go straight to {}|open the {} website|"
        "navigate over to {}|i want to visit {}|get me onto {}|launch {} in my browser|"
        "browse to {} in a new tab|head to {}|view {} online|jump to {}|open {} homepage|"
        "open a browser with {}|use firefox to access {}|let's visit {}|pull up {} for me", websites)
    subjects = ("best coffee shops|how to paint flowers|tennis lessons|guitar chords|trains to paris|"
        "recipes for dinner|how tall is everest|new game reviews|local libraries|how to make a kite|"
        "cat videos|weather in tokyo|where to buy a desk|cheapest flights|electric cars|summer jobs|"
        "css grid examples|monet paintings|science fairs|restaurants near me|camera prices|cycling routes|"
        "why is the sky blue|40 inch tv|hotels under $100|what is a comet|mars images|"
        "easy yoga poses|bookshops in mumbai|best hiking trails|the lunar eclipse|learn german online|"
        "carrot cake|history of jazz|piano tutorials|music theory|free fonts|wireless speakers|"
        "garden ideas|film reviews|bus schedules|kids books|beginner guitar lessons|indian railways|"
        "birds of prey|easy bread recipe|local workshops|how to grow basil|red panda photos").split("|")
    fill("search",
        "google {}|search the web for {}|find {} on google|look up {} online|"
        "search {}|look for {} on the web|web search for {}|show results for {}|"
        "find information about {}|get me search results for {}|open firefox and search for {}|"
        "run a search on {}|use a browser to look up {}|can we google {}|"
        "find me {} online|do an internet search for {}|look {} up for me|search online for {}|"
        "open browser and google {}|look up {} for me|find web pages about {}|browse for {}",subjects)
    music = ("the beatles|fleetwood mac|adele|a r rahman|arijit singh|taylor swift|miles davis|"
        "pink floyd|the weeknd|mozart|dua lipa|ed sheeran|beyonce|daft punk|arctic monkeys|"
        "bollywood classics|old hindi songs|jazz|chill beats|heavy metal|piano music|classical music|"
        "hip hop|lo-fi|soul|retro music|electronic music|flute music|guitar solos|soft rock|"
        "soft music|nature sounds|acoustic covers|ocean waves|workout music|rain sounds|"
        "instrumental music|calm study music|smooth jazz|morning songs|dance music|relaxing music|"
        "stairway to heaven|let it be|rolling in the deep|bad guy|blinding lights|take on me|"
        "perfect by ed sheeran|wonderwall|believer|dancing queen|hey jude|watermelon sugar|"
        "here comes the sun|counting stars|blue moon|night train|moonlight sonata|despacito|"
        "tum hi ho|channa mereya|kesariya|best day of my life|lose yourself|waka waka").split("|")
    fill("play",
        "play {}|play {} on youtube|put on {}|i'd love to listen to {}|"
        "start {} on youtube|queue up {}|put on some {} for me|"
        "open browser and play {} on youtube|open firefox then play {}|i want to hear {}|"
        "stream {} on youtube|play some {}|youtube play {}|let's listen to {}|"
        "open youtube and play {}|play {} for me|open the browser and play {} in youtube|"
        "put {} on|play the song {}|start playing {}|find {} and play it|"
        "find me {} on youtube and play it|play a track by {}|listen to {} on youtube|"
        "play something by {}|turn on some {}|get {} playing|play music by {}|"
        "start the song called {}|play {} in my browser|on youtube play {}|"
        "i feel like listening to {}|how about playing {}|please put {} on youtube",music)
    fill("clarify","look up {}|search for {}|find {} online|google {}|search {} on the web|"
         "can you look up {}|find information about {}|use a browser to search for {}",
         ["it","that","something","this","that thing","what I said","the same thing","that topic"])
    fill("clarify",
        "open {}|show me {}|bring up {}|pull up {}|i want to open {}|"
        "launch {}|open {} again|i need {}|can you show {}|load {}|"
        "open {} for me|open {} from earlier|open {} but I forgot the name|"
        "open {} that I mentioned|try opening {} now|i'd like to see {}|"
        "i was hoping to open {}|find and open {}|i need help opening {}|"
        "start {}|open {} in a window",
        ("an application|the program|that website|a site|the application|that one|it|the usual app|"
         "a webpage|a website|the app|that program|the web page|the link|an app|the same thing|"
         "an unnamed site|my favorite site|the software|that site|something|another website|a program").split("|"),limit=365)
    fill("clarify",
        "play {}|play {} on youtube|put on {}|play {} in youtube|"
        "open browser and play {}|open youtube and play {}|i want to hear {}|"
        "i'd like to listen to {}|on youtube play {}|start playing {}|let me hear {}|"
        "open the browser then play {} in youtube|i want {} playing|queue up {}|"
        "play {} again|find and play {}|can you play {}|play {} for me|"
        "go to youtube and play {}|stream {}|play {} in my browser|play {} next|"
        "get {} playing|play {} from earlier|let's listen to {}",
        ("a song|some music|something|it|a track|music|a video|some songs|a tune|that song|"
         "my favorite song|a music video|a youtube song|the same song|songs|song|that track|"
         "one song|another song|the song|the video|a random song|a playlist").split("|"))
    fill("other",
        "what is {}|how does {} work|explain {} to me|why do people use {}|"
        "what can I do with {}|how do I open {}|what is the purpose of {}|teach me about {}|"
        "write a poem about {}|tell me a story about {}|describe {}|tell me about {}|"
        "who made {}|i don't want to open {}|do not launch {}|avoid starting {}|"
        "close {}|stop {}|quit {}|please never open {}|remove {}|install {}|"
        "update {}|where can I find {}|how can i use {}|is {} free",
        apps+list(brands),False)
    if counts != Counter(COUNTS):
        raise ValueError(counts)
    rng.shuffle(rows)
    return rows

if __name__ == "__main__":
    rows=build()
    (ROOT/"desktop_4000.jsonl").write_text("".join(json.dumps(x, ensure_ascii=False)+"\n" for x in rows),
                                          encoding="utf-8")
    print(len(rows),Counter(row["plan"]["action"] for row in rows))
