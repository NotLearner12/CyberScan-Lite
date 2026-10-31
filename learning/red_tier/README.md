# Red: advanced reading notes

Use this folder for your own explanations and small isolated experiments.
There is no requirement to reproduce these whole modules.

Study one function or test at a time from:

- Provider services: request, timeout, error, and normalized result handling.
- threat_intelligence_service.py: combining providers and using cached results.
- verdict_service.py: translating evidence into cautious conclusions.
- report_service.py: arranging evidence in a PDF.
- provider_usage_service.py: recording calls and cache activity.

For each selected function, write:

1. What are its inputs and output?
2. Which functions or external systems does it depend on?
3. What happens when a provider fails or has no match?
4. Which test protects that behavior?
5. What additional small test would you write?

Use invented provider responses for experiments. A long test file can contain
many simple independent cases; judge the case you are studying, not file length.
