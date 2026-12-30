"""Offline supervised examples. Nothing here is imported by the desktop runtime."""
import json
import random
from pathlib import Path


def examples():
    rng = random.Random(424)
    rows = {}

    def add(action, phrase, value=""):
        key = phrase.strip().casefold()
        plan = dict(action=action, value=value)
        if key in rows:
            assert rows[key]["plan"] == plan
        rows[key] = dict(request=phrase.strip(), plan=plan)

    def group(action, phrases, items, n):
        for i, phrase in enumerate(phrases.split("|")):
            for item in rng.sample(items.split("|"), n):
                label, _, value = item.partition(":")
                add(action, phrase.replace("X", label), value or label.lower())

    group("open_app",
          "open X|can you start X please|let's launch X|please bring up X|run my X|"
          "get X running|I'd like to use the X app|start the X for me|"
          "could you pull up X|opn X|switch to X|fire up my X|i need X|open the X window",
          "Firefox|calculator|text editor|VLC|browser|calendar|file manager|notepad|"
          "Paint|Chrome|LibreOffice|music player|Thunderbird|settings|clock|camera|"
          "web browser:browser|internet browser:browser", 6)
    group("visit",
          "open X|take me to X|can you visit X for me|navigate to X|bring up X in the browser|"
          "launch browser and go to X|please go to the X site|show me X|opn X|"
          "I want to browse X|get onto X|load X in firefox|go to X",
          "Youtube:youtube.com|Google:google.com|Wikipedia:wikipedia.org|GitHub:github.com|"
          "Reddit:reddit.com|Netflix:netflix.com|YouTube.com|example.org|mozilla.org|"
          "archive.org|python.org|openstreetmap.org|wikipedia.org|news.example.com|xkcd.com|"
          "Spotify:spotify.com|Vimeo:vimeo.com|BBC:bbc.com|Stack Overflow:stackoverflow.com", 7)
    group("search",
          "look up X|google X|search for X|find X online|can you search the web for X|"
          "search X on google|please look for X on the internet|open browser and search X|"
          "web search X|find me information about X|do a search for X|i need web results for X",
          "pasta recipes|rainfall in delhi|budget laptops|the french revolution|art museums|"
          "how to fold a crane|piano lessons|green tea|birds of india|new films|bike repair|"
          "software tutorials|tea shops near me|buses to london|telescope photos|cats and dogs", 6)
    group("play",
          "play X|play X on youtube|open browser and play X in youtube|put on some X|"
          "I'd like to hear X|start playing X|find and play X for me|can you play X on youtube please|"
          "listen to X|go to youtube and play X|open youtube and put on X|play the song X|"
          "youtube play X|i want to listen to X|play X music|ply X on youtube|put X on",
          "soft jazz|classical|blue train|yesterday|queen|rain sounds|lofi beats|chill music|"
          "here comes the sun|abba|shape of you|nirvana|acoustic guitar|ambient|synthwave|"
          "coldplay|calm piano|hotel california|radiohead|country|indian folk|rock|film songs", 6)
    for phrase in (
        "open youtube|go to youtube please|load up youtube|open the youtube website|"
        "open browser and open youtube|launch youtube.com|open youtub|open youtube in browser"
    ).split("|"):
        add("visit", phrase, "youtube.com")
    for phrase in (
        "open browser|open a browser|launch the browser|start the web browser|open my browser please|"
        "i need to go online|can you open up a browser for me"
    ).split("|"):
        add("open_app", phrase, "browser")
    for phrase in (
        "play|open|go to|visit|start app|launch a program|load that page|play a track|play music|"
        "play a song|open a website|play on youtube|play a video|put on a song|play a song on youtube|"
        "open browser and play song in youtube|open browser and play youtube songs|play youtube music|"
        "youtube play some music|i want to listen to music|play song|open the website|find a song for me|"
        "play a youtube video|play me some music|search for|look it up|launch the app|show me a site|"
        "what about a song|could you put on something|go to a site|can you open a tab and play music|"
        "start the program|could you open an app|take me there|load a web page|open youtube and play a song|"
        "open firefox and play some songs|play a tune in youtube|put some music on|play songs in youtube|"
        "i need a song|open that app|can you start it|play some songs|please play something|run an app"
    ).split("|"):
        add("clarify", phrase)
    for phrase in (
        "hi|hello there|thank you|good morning|how are you|what is your name|what can you do|"
        "write me a poem|what is a browser|what does youtube do|how do I launch Firefox|"
        "how can i play songs on youtube|what is music|who created google|what time is it|"
        "describe a sunset|what's the weather today|explain how a calculator works|tell a joke|"
        "translate hello to german|what is the capital of egypt|write a story about a puppy|"
        "turn up volume|turn bluetooth on|stop music|close the window|close firefox|"
        "install an app|uninstall the browser|clear the history|delete my downloads|change my wallpaper|"
        "turn off the computer|reboot now|send a message|download a movie|edit my photo|"
        "save this file|copy the entire folder|delete a file|change my settings|pay my bill|"
        "explain photosynthesis|i don't want to open anything|don't play any music|don't start firefox|"
        "do not open youtube|cancel|never mind|why are you not playing music|tell me about youtube|"
        "search history should be erased|where is firefox installed|recommend a song|suggest some music|"
        "calculate five plus two|goodbye|order some food|can you hear me|what is the best web browser|"
        "how do I search the web|help with maths|is youtube free|open the door|play a game of chess"
    ).split("|"):
        add("other", phrase)
    return list(rows.values())


if __name__ == "__main__":
    rows = examples()
    Path("desktop_train.jsonl").write_text(
        "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows), encoding="utf-8")
    print(len(rows), "desktop examples")
