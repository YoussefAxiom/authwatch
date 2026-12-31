# Security policy

This repository is Youssef Ahmed's personal project. It is public so it can be read, not so it can be
changed: the code belongs to its author, and no modification is accepted without his explicit approval.

- `main` is protected: no force pushes, no branch deletion, every change arrives as a pull request.
- The only account with write access is the owner.
- Issues and pull requests from outside are reports, not permission to change anything.

## Reporting a vulnerability

Open a private advisory from the **Security** tab, with the affected rule or parser case and a sample
line that reproduces it. Please do not attach a real auth log; anonymise the addresses and usernames.

## Data

The repository contains no real logs, no credentials and no personal data. The sample log is generated
by `scripts/generate_log.py`, and the tool never sends anything off the machine.
