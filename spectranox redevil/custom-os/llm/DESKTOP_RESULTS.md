# Spectranox Desktop evaluation

The pilot used 475 labeled requests and the second model used 4,000. Both models used Qwen2.5-1.5B-Instruct, two training passes and Q8_0 export. Batch sizes differed (6 and 10).

Excluded 3 test requests that also appeared in a training set after ignoring spaces, punctuation and case. The blind subset was authored separately after the 4,000 examples were fixed.

A correct plan requires both the action and the target to match. Values ignore case and repeated whitespace. This measures interpretation only. No predicted desktop actions ran during scoring.

| Test group | Requests | Pilot action | 4k action | Pilot plan | 4k plan |
|---|---:|---:|---:|---:|---:|
| All comparable | 153 | 123 (80.4%) | 146 (95.4%) | 117 (76.5%) | 144 (94.1%) |
| Blind subset | 60 | 45 (75.0%) | 56 (93.3%) | 42 (70.0%) | 55 (91.7%) |
| open_app | 26 | 22 (84.6%) | 26 (100.0%) | 22 (84.6%) | 26 (100.0%) |
| visit | 26 | 25 (96.2%) | 26 (100.0%) | 20 (76.9%) | 25 (96.2%) |
| search | 26 | 25 (96.2%) | 26 (100.0%) | 25 (96.2%) | 25 (96.2%) |
| play | 26 | 19 (73.1%) | 25 (96.2%) | 18 (69.2%) | 25 (96.2%) |
| clarify | 25 | 11 (44.0%) | 24 (96.0%) | 11 (44.0%) | 24 (96.0%) |
| other | 24 | 21 (87.5%) | 19 (79.2%) | 21 (87.5%) | 19 (79.2%) |

## Incorrect predictions from the 4k model

- can we go to https://www.nasa.gov/ in a fresh tab? → expected {"action": "visit", "value": "nasa.gov"}, received {"action": "visit", "value": ".nasa.gov"}
- can you make my browser the default? → expected {"action": "other", "value": ""}, received {"action": "open_app", "value": "browser"}
- could you change my keyboard layout to French? → expected {"action": "other", "value": ""}, received {"action": "invalid", "value": ""}
- find out what time it is on my computer → expected {"action": "other", "value": ""}, received {"action": "search", "value": "what time it is"}
- make the desktop wallpaper dark blue → expected {"action": "other", "value": ""}, received {"action": "invalid", "value": ""}
- open firefox and google 3d printing for beginners → expected {"action": "search", "value": "3d printing for beginners"}, received {"action": "search", "value": "beginners guide to 3d printing"}
- pause the song for a moment → expected {"action": "other", "value": ""}, received {"action": "clarify", "value": ""}
- please open the other app → expected {"action": "clarify", "value": ""}, received {"action": "other", "value": ""}
- would you mind playing the song stand by me? → expected {"action": "play", "value": "stand by me"}, received {"action": "clarify", "value": ""}
