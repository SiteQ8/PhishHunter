#!/usr/bin/env python3
"""
PhishHunter from Python, in three short examples.

The names end in .example, which belongs to nobody, so running this file contacts no real site.
"""

from phishhunter import PhishHunter, URLAnalyzer


def one_link():
    result = PhishHunter().analyze_url('https://secure-login-verify.bank.example/account')
    print(f"{result.url}: {result.confidence_score:.2f}")
    for method, found in result.details.items():
        print(f"  {method}: {found['score']:.2f} {found['risks']}")


def many_links():
    hunter = PhishHunter()
    results = hunter.batch_analyze([
        'https://bank.example/',
        'https://parcel-fee-update.example/pay',
        'https://account-verify.shop.example/login',
    ])
    hunter.save_results(results, 'example_results.json')
    hunter.save_results(results, 'example_results.csv')
    print(f"{len(results)} results saved to example_results.json and example_results.csv")


class MyBrand(URLAnalyzer):
    """Adds a rule of your own: your brand in a name that is not yours."""

    def analyze(self, url):
        score, risks = super().analyze(url)
        if 'mybrand' in url and not url.startswith('https://mybrand.example/'):
            score, risks = min(score + 0.5, 1.0), risks + ['my_brand_elsewhere']
        return score, risks


def own_rule():
    hunter = PhishHunter()
    hunter.url_analyzer = MyBrand()
    result = hunter.analyze_url('https://mybrand-offers.example/')
    print(f"{result.url}: {result.details['url_analysis']}")


if __name__ == '__main__':
    one_link()
    many_links()
    own_rule()
