# Spectranox security globe: the plan

2026-12-27. This is a plan only. Nothing is built, and the final image (run 30) is not touched.
"Spectranox Globe" is a working name.

## In short

- A separate app in Spectranox OS: a 3D globe that shows **the customer's own security work** on top of world events.
- God's Eye View already shows planes, ships, satellites and cameras. Its public description has no cyber threat data,
  alerts or reports. That gap is our product. We do not try to beat it at planes and cameras.
- **The free threat lists are nearly empty**, so a rich live attack map needs our own sensors or a paid data service.
- Before anything else comes a short trial: does a 3D globe run well enough inside Spectranox OS?

## What it shows

| Layer | Where it comes from | Stage |
|---|---|---|
| My permitted targets and what was found on them | The customer's own Spectranox cases | 1 |
| Weaknesses attackers are using right now, matched to my findings | US government list (CISA KEV) | 1 |
| Earthquakes | US Geological Survey | 1 |
| Tor exit points, malware control servers | Tor Project, abuse.ch (few entries) | 1 |
| Attacks seen by Spectranox sensors | Our own sensors (see below) | 2 |
| Planes | adsb.lol | 3 |
| Fires | NASA FIRMS | 3 |
| Ships, satellites | Only after a supplier or its terms are settled | Later |

What it does beyond a map:

- **Stage 2:** alerts ("a weakness on your target is now being attacked"), a timeline to go back in time, and saved views.
- **Stage 3:** ask the AI about what is on screen, with the source named for each answer, and a client report with pictures.

## Rules

1. No following of private people, cars, phones or faces. No private cameras.
2. Every point names its source and time. Old data is shown as old. Nothing is invented to look busy: no fake attack lines.
3. An internet address gives only a rough place. We show a country or an area, never a house.
4. The globe only shows. A scan is started the normal way, with the same permitted-target check and approval.
5. Client targets and findings stay on the laptop. They are never sent to a map or data service.
6. When the cover switch is on, the globe downloads nothing outside the cover. If that can't be ensured, it stays offline.
7. We write our own code, name and design. "God's Eye View" is a trademark. World Monitor, a similar project, uses a
   licence (AGPL) that would require us to publish our code if we built on it.

## Data: checked on 2026-12-27

| Source | Paid product allowed? | What it held when I checked |
|---|---|---|
| CISA KEV | Yes (CC0) | 1,867 weaknesses, updated 23 Dec |
| Feodo Tracker (abuse.ch) | Yes (CC0) | **5 servers, 4 of them offline; none seen online since March 2026** |
| SSL Blacklist (abuse.ch) | Yes (CC0) | **0 entries; last updated January 2025** |
| Tor exit list | Licence not found, must be confirmed | 1,344 addresses |
| USGS earthquakes | Third-party copy says public domain; official page not readable | 31 in one day |
| adsb.lol planes | Yes, with credit and share-alike rules (ODbL) | 45 planes near Hyderabad |
| DB-IP Lite (address to country) | Yes, with a visible link (CC BY) | 8 MB file, monthly |
| Natural Earth (map) | Yes, public domain | Has a version drawn from India's viewpoint |
| NASA FIRMS fires | Open data; paid use not confirmed | Not tested |
| CelesTrak satellites | Paid use not stated | Not tested |

**Not usable without paying or written permission:** Cloudflare Radar data (non-commercial only), AbuseIPDB free plan,
GreyNoise, URLhaus and ThreatFox, ransomware.live, OpenSky. aisstream (ships) closes its free service on 31 December 2026.
Google's 3D cities forbid offline use and storing. Cesium's hosted service needs a separate agreement to ship in a product.

## Where the live attack picture comes from

| Choice | Good | Bad |
|---|---|---|
| **A. Our own sensors (recommended)** | We own the data, it is real, nobody else has it, and customers can't get it elsewhere | Small at first; servers cost money monthly and need care |
| B. A paid data service | Rich from day one | Monthly cost; many forbid passing the data on to customers |
| C. Free lists only | No cost | Almost nothing to show |

Sensors are decoy servers that only record who knocks. They run on separate rented servers, never on customers' laptops.
The provider must allow them. Prices for A and B were not collected; they need quotes.

## The map of India

Indian law makes it an offence to publish a map of India that does not match the Survey of India's maps (up to six months
in prison, a fine, or both; Criminal Law Amendment Act 1961, section 2(2), added in 1990). So:

- The globe uses its own bundled map, never an outside map service.
- The India outline is compared with the Survey of India's published map before release. Natural Earth's India version is a
  starting point, not proof.
- A lawyer confirms it before the globe is sold. This plan is not legal advice.

## How it is built

- **App:** opens from the menu in its own window, using the browser already in the OS, the same way as the chat page. It is
  reachable only from the laptop itself and protected by the same kind of one-time key.
- **Globe drawing:** first choice MapLibre (free licence, BSD), because one tool draws both the globe and a flat map. Second
  choice globe.gl (MIT). The trial decides. CesiumJS itself is free too, but its strengths (3D cities, terrain) are not needed.
- **Weak computers:** a flat map with the same information when 3D is too slow or missing.
- **Data collector:** a small background helper with a fixed list of sources. It downloads politely, keeps a copy, and works
  offline with the last copy. The addresses of sources can only be changed by us.
- **Customer results:** cases are encrypted. The user unlocks a case with its passphrase to show it, and closing the globe
  forgets it. The case format needs a small reader that picks out targets and findings.
- **Our server:** sends the sensor data, signed. Services that forbid passing data on are never sent through it.
- **Plans:** switched per plan with the feature settings that already exist, and by the admin from the Admin Center.

## Stages, each with a clear finish

**0. Trial (small).** Globe with a bundled map and 5,000 test points. Passes if it is smooth on a real laptop with built-in
graphics, and the flat map is usable in VirtualBox with 1 processor, 4 GB memory and no 3D. Speed and memory are measured,
not guessed. If 3D fails everywhere, the product becomes a flat map.

**1. First version (medium).** Globe and flat map, India map checked, offline use, my targets and findings, weakness match,
earthquakes, malware servers, sources shown. Tor points only once their licence is confirmed.
Finished when a real case shows correctly, nothing about a client leaves the laptop (checked by recording the network
traffic), and it is compared with real globes on screen.

**2. Live security (large).** Sensors, alerts, timeline, saved views.
Finished when an attack on a sensor that we make ourselves appears on the globe with the right time and country.

**3. AI and reports (large).** Questions with sources, client report, planes and fires.
Finished when each statement in a set of test answers can be traced to data on the globe.

It goes into the image only when you order a new one.

## Main risks

| Risk | What we do |
|---|---|
| Too slow in virtual machines | Stage 0 first; flat map |
| A data service closes or changes its terms | Each source can be switched off alone; terms rechecked before every release |
| Sensors look empty at first | Show the honest count and "since" date; start with a few places |
| Wrong India outline | Comparison and lawyer before sale |
| Customers think the globe proves who attacked | Wording: "traffic seen from", never "attacked by" a country |

## Decisions for the owner

1. **Attack data: decided 2026-12-27, our own sensors.**
2. **Who gets it.** Recommended: Free gets the world view; Security adds own results, alerts and live threats; Ultimate adds
   timeline, AI and client reports.
3. **Start stage 0?** It costs nothing and does not depend on 1 and 2.

## What I did not check

- Nothing was drawn or measured in the OS yet. The browser's 3D support inside VirtualBox is unknown.
- The official terms pages of OpenSky, USGS, NASA and Google could not be opened directly; those lines rest on their other
  documents or on other sites. God's Eye View's licence file itself was not read, only its badge ("MIT").
- Prices for sensors, paid data and legal advice.

## Sources

[God's Eye View](https://github.com/bilawalsidhu/gods-eye-view) ·
[World Monitor](https://raw.githubusercontent.com/koala73/worldmonitor/main/README.md) ·
[CISA KEV](https://github.com/cisagov/kev-data) · [abuse.ch terms](https://abuse.ch/terms-of-use/) ·
[adsb.lol](https://www.adsb.lol/docs/open-data/api/) · [aisstream](https://aisstream.io/documentation) ·
[OpenSky API](https://openskynetwork.github.io/opensky-api) · [USGS feed](https://earthquake.usgs.gov/earthquakes/feed/v1.0/geojson.php) ·
[USGS data copy](https://gee-community-catalog.org/projects/global_earthquakes/index.md) ·
[CelesTrak](https://celestrak.org/usage-policy.php) · [NASA FIRMS key](https://firms.modaps.eosdis.nasa.gov/api/map_key) ·
[Cloudflare Radar](https://radar.cloudflare.com/about) · [AbuseIPDB](https://www.abuseipdb.com/legal) ·
[GreyNoise](https://www.greynoise.io/terms) · [ransomware.live](https://www.ransomware.live/t&c) ·
[DB-IP Lite](https://db-ip.com/db/lite.php) · [Address accuracy, MaxMind](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data) ·
[Natural Earth terms](https://www.naturalearthdata.com/about/terms-of-use/) ·
[Natural Earth borders](https://www.naturalearthdata.com/about/disputed-boundaries-policy/) ·
[Google 3D Tiles rules](https://developers.google.com/maps/documentation/tile/policies.md.txt) ·
[Cesium pricing](https://cesium.com/platform/cesium-ion/pricing/) · [CesiumJS](https://github.com/CesiumGS/cesium) ·
[MapLibre](https://maplibre.org/projects/gl-js/) · [globe.gl](https://github.com/vasturiano/globe.gl) ·
[Criminal Law Amendment Act 1961](https://www.uppolice.gov.in/Site-Content/uploaded-content/pdf/cl_amendment_act_1961.pdf)
