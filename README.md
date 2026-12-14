# ctwatch

[![ci](https://github.com/xuange-hu/ctwatch/actions/workflows/ci.yml/badge.svg)](https://github.com/xuange-hu/ctwatch/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)


**English** · [简体中文](README_CN.md)

> Certificate Transparency / brand impersonation · zero dependencies ·
> evidence-first · text and JSON come from the same `Report`

## What it answers

A new certificate for a domain that is *almost* yours is issued several times a
day, and nobody watches the CT feed by hand. `ctwatch` reads certificate entries
and answers three questions about each one:

1. Is this name a lookalike of a domain I protect — edit distance, digit
   substitution (`examp1e.com`), homoglyph substitution (`rnicrosoft.com`)?
2. Is it a wildcard that covers far more hosts than the brand needs?
3. Was it signed by an issuer that is not on my list?

## Why this exists

Takedown starts too late because discovery is manual. Two details make manual
review fail: `rn` reads as `m` at a glance, and `1` reads as `l`. Both are
detected here deterministically, with the exact string that triggered the
finding — so a takedown request has evidence attached, not a hunch.

## Install

```bash
git clone https://github.com/xuange-hu/ctwatch
cd ctwatch
pip install -e .
ctwatch --help
```

No install needed: `python -m ctwatch` works from the checkout.

## Three steps

```bash
python -m ctwatch demo --dir demo-out            # 1. four entries, three bad
python -m ctwatch watch entries.json --protected example.com,microsoft.com   # 2. your own CT export
python -m ctwatch demo --format json             # 3. same report, structured
```

Step 1 prints this (measured on this machine):

```text
ctwatch report
  certs seen : 4
  findings   : 4
  [critical] CW002 entry#0 lookalike of protected domain example.com (homoglyph-substitution)
             evidence: examp1e.com
  [medium  ] CW001 entry#1 wildcard certificate covers many hosts
             evidence: *.example.com
  [critical] CW002 entry#3 lookalike of protected domain microsoft.com (homoglyph-substitution)
             evidence: rnicrosoft.com
  [high    ] CW003 entry#3 issuer Unknown CA not in allow-list
             evidence: rnicrosoft.com
  note: lookalike detection is heuristic; human review required before takedown requests
```

## Rules

| id | severity | what it means |
| --- | --- | --- |
| CW001 | medium | wildcard certificate (`*.example.com`) — normal for a CDN, suspicious for a brand |
| CW002 | critical | lookalike of a protected domain: edit distance 1, digit substitution, or homoglyph |
| CW003 | high | issuer not in the allow-list (an unknown CA issuing your name is the interesting case) |

The report always ends with a note saying the detection is heuristic and that a
human decides before a takedown request. That sentence is part of the output on
purpose: a tool that implies certainty about impersonation is dangerous.

## Text and JSON are the same report

`--format text` (default) is for a human, `--format json` for a pipeline; both
render one `Report`, so counts and rule ids cannot disagree.
`--fail-on critical|high|medium|low|none` decides the exit code and defaults to
`none` — a feed with a wildcard certificate should not break your build by
default.

## Configuration

`config/example.yaml` holds the protected-domain list, the issuer allow-list and
the lookalike thresholds. The tool itself has no dependencies.

## Verify it

```bash
PYTHONPATH=src python -m pytest -q -o addopts=
```

- every test passes (9 in this repository)
- text and JSON agree on finding count and rule ids
- the demo is reproducible in a clean directory and prints real evidence lines
- empty input must produce a visible note — "no anomaly here" is not "no
  certificate was issued"

## Design rules

1. **Evidence you can re-check.** Every conclusion carries the entry index and
   the exact name that triggered it.
2. **Silence is failure.** With no hits the report states that feed completeness
   was not verified.
3. **Heuristic, and says so.** The last line of every report is the human-review
   reminder.

## Roadmap

Read the CT log API directly (streaming, resumable); cluster findings by
registrar; emit a ready-to-send takedown draft per cluster.

## License

MIT · xuange-hu

## Same fleet

Single-purpose tools are useful alone and a process together:
[seclint](https://github.com/xuange-hu/seclint) dispatches files by name to ten
auditors and merges their SARIF into one report, marking lines where two engines
that share no code object to the same place.

The rest: `entropy-lens`, `jwt-forensics`, `gitscrub`, `constant-time-audit`,
`blast-radius`, `attest-chain`, `policy-ce-engine`, `prompt-inject-lint` /
`mnemovet`, `sbom-poison-diff`, `pqscope`, `ctwatch`, `bpfwarden`,
`workflowlint`.

Full index: [@xuange-hu](https://github.com/xuange-hu).