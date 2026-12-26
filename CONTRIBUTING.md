# Contributing to ThreatClock

Thank you for helping. The easiest useful changes are small ones:

- **A headline has the wrong type**: add or change a word in `config/keywords.json`.
- **A sponsored post or roundup got through**: add a pattern to `skip` in the same file.
- **A new feed**: see "Add a feed" in the [README](README.md). It must be free, public and about cyber security.

## Ground rules

1. No ransomware leak-site feeds: they are noisy, unverified and name victims.
2. From news feeds, save only the headline, link, source and time.
3. All feed text is untrusted: put it on the page with `textContent`, allow only https links, and keep the Content Security Policy strict.
4. Python standard library only, and plain HTML, CSS and JavaScript. No packages and no build tools.
5. When unsure whether two stories are the same, keep them separate.

Run `python -m unittest discover tests` before opening a pull request. By contributing you agree that your work is released under the MIT licence.
