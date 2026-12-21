## What this changes

<!-- One paragraph. What was wrong or missing, and what the change does about it. -->

## Why

<!-- The log evidence, the issue number, or the technique this covers. -->

Closes #

## Checks

- [ ] `python3 -m unittest discover -s tests -t . -v` passes
- [ ] `python3 -m winlog_hunter rules validate` passes, if a rule changed
- [ ] The full sample scan still produces the same alert count (23 alerts, 4 critical), or the difference is explained below
- [ ] Any log or event added under `samples/` is synthetic or fully sanitised: no host names, user names, IP addresses or SIDs from a real machine
- [ ] README updated if a rule, the CLI or an input format changed

## Effect on detections

<!-- Which rules fire more, which fire less, and what a false positive looks like now. -->
