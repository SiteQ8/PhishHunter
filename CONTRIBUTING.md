# Contributing

```bash
git clone https://github.com/SiteQ8/PhishHunter.git
cd PhishHunter
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
python -m pytest
python examples.py
```

A new side is a class with one method that returns a score from 0 to 1 and a list of reasons:

```python
class NewSide:
    def analyze(self, url):
        risk_score, risk_factors = 0.0, []
        # look at the link here
        return min(risk_score, 1.0), risk_factors
```

Call it from `PhishHunter.analyze_url` beside the others, and say in the README what it looks at.

- Use names that end in `.example` in code, tests and documents. Do not check a live site that is not yours.
- Never commit an API key. `config.json` is already ignored.
- Report a vulnerability by email to site@hotmail.com, not in a public issue.
