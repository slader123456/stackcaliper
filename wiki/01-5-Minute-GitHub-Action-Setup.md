# 1. 5-Minute GitHub Action Setup

StackCaliper checks your Pull Requests automatically so expired runtimes, retiring payment APIs, missing edge worker limits, and leaked API keys never merge silently.

1. In your GitHub repo, create `.github/workflows/stackcaliper.yml`:

```yaml
name: StackCaliper PR Check
on: [pull_request]
jobs:
  check:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - uses: slader123456/stackcaliper@v1
        with:
          target-path: "."
          output-format: "text"
          fail-on-findings: "true"
```

2. Commit and open a Pull Request. Zero configuration files needed.
