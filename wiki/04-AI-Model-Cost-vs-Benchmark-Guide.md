# 4. AI Model Cost vs. Benchmark Guide

Choosing an LLM solely on price-per-token wastes money if the cheaper model fails coding tests, while choosing only the top coding score can cost 10x too much.

StackCaliper ranks every model by:
- **Coding Score** (polyglot + repo bug-fixing benchmarks)
- **Writing Score** (long-form clarity & instruction accuracy)
- **Reasoning Score** (multi-step math/logic evals)
- **Pareto Value Score** = `Task Score / (1 + ln(1 + Monthly_USD))`

Query via REST (supports `currency=USD|CAD|EUR|GBP|AUD|JPY` and `lang=en|fr|es|de|pt|it|nl|ja|ko|zh|hi|ar`):
```bash
curl -s "https://stackcaliper.ca/api/v1/benchmarks/recommend?task=coding&input_millions=25&output_millions=5&currency=CAD&lang=en&current_sku=gpt-4o"
```
