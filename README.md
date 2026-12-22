<!-- logo -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="about/logo-dark.svg">
    <img src="about/logo.svg" height="84" alt="PhishHunter">
  </picture>
</p>
<!-- /logo -->

# PhishHunter

PhishHunter takes a link, looks at it from six sides and gives each side a score with its reasons. It is a single Python file for the command line, and it can be called from your own code.

## Run it

With Python 3.7 or later:

```bash
git clone https://github.com/SiteQ8/PhishHunter.git
cd PhishHunter
pip install -r requirements.txt

python phishhunter.py https://secure-login-verify.bank.example/account
```

```
https://secure-login-verify.bank.example/account
  Phishing, mean score 0.47
  url_analysis           0.40  phishing_keyword_secure, phishing_keyword_account, phishing_keyword_verify, phishing_keyword_login
  domain_reputation      0.09  whois_lookup_failed
  certificate_analysis   0.50  certificate_error
  whois_analysis         0.10  whois_lookup_failed
  dns_analysis           0.80  domain_not_found
  ml_detection           0.91  high_ml_phishing_probability
```

`.example` belongs to nobody, which is why the name does not resolve and has no certificate.

| Option | What it does |
|---|---|
| `-f links.txt` | Checks the links in a file, one on each line |
| `-o results.json` | Saves the results, as `.json` or `.csv` |
| `--threshold 0.4` | Mean score from which a link counts as phishing. Without it the settings decide, and without settings it is 0.3 |
| `-c config.json` | Reads your keys and settings |
| `-v` | Shows what each step does |

`python install.py` installs the same packages and writes a first `config.json`.

## The six sides

Each side is scored from 0 to 1, and the result is their mean.

| Side | What it looks at |
|---|---|
| `url_analysis` | A name longer than 50 characters, 13 endings such as .tk and .top, many subdomains, 11 words such as verify and login, an IP address, a link shortener, many hyphens, letters outside ASCII |
| `domain_reputation` | The age of the name: under 30 days, 90 days or a year. Five patterns such as a name with both paypal and secure. The share of VirusTotal engines that call it malicious or suspicious, when you give a key |
| `certificate_analysis` | No valid certificate, more than five names on it, or one issued in the last week when it was made to last more than 100 days. The free certificate that most honest small sites have adds nothing |
| `whois_analysis` | The registrar, a hidden owner, the country of the owner |
| `dns_analysis` | A name that does not exist, no mail server, an address that starts with 185, 194, 91 or 5 |
| `ml_detection` | A small random forest, trained at start on the 12 example links in the code |

## From Python

```python
from phishhunter import PhishHunter

hunter = PhishHunter()
result = hunter.analyze_url('https://secure-login-verify.bank.example/account')

print(result.confidence_score, result.risk_factors)
for side, found in result.details.items():
    print(side, found['score'], found['risks'])
```

`batch_analyze` takes a list and checks five links at a time. To add a rule of your own, extend `URLAnalyzer`. Both are in [examples.py](examples.py).

## Settings

```json
{
  "api_keys": { "virustotal": "" },
  "detection_settings": { "confidence_threshold": 0.3, "max_workers": 5, "timeout": 10 },
  "phishing_keywords": ["login", "verify", "account"]
}
```

| Setting | What it does |
|---|---|
| `virustotal` | Your key for the VirusTotal API, version 3. Without one the question is not asked. A wrong key or a used-up quota is written to the log |
| `confidence_threshold` | Mean score from which a link counts as phishing |
| `max_workers` | How many links are checked at a time |
| `timeout` | Seconds to wait for VirusTotal, for the certificate and for DNS |
| `phishing_keywords` | Your own words in place of the 11 that `url_analysis` looks for |

Leave out what you do not want to change.

## Limits

- Six scores are averaged, so the mean stays well under the highest of them: a side that finds everything wrong moves it by a sixth. Read the sides, and use the mean to sort many links.
- Twelve examples are too few for a classifier to be trusted. Treat its score as a demonstration.
- The check opens a connection to the site and asks its DNS and WHOIS servers, so the owner can see your address. Check unknown links from an isolated network.
- The links you check are written to `phishhunter.log` in the current folder.

Scores changed in 1.1.0, see the [changelog](CHANGELOG.md).

## Tests

```bash
pip install pytest
python -m pytest
```

They stay on your machine: VirusTotal, the certificate and DNS are stand-ins.

<!-- about -->
## The author and the book

<a href="https://cyberingulf.3li.info/"><img src="about/books-en.webp" width="360" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

PhishHunter is by [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait who leads security architecture at one of the largest financial institutions in the country and chairs cybersecurity risk committees in the financial sector in Kuwait and the Arabian Gulf.

Its information is used to update his textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/). Every sign has a weight and a reason in the code. When fraudsters change their habits the weights change, and they show the book which signs to explain first. It adds:

- How to examine a suspicious link in stages, from the name to the certificate and the date it was registered (chapter 2, Threat Actors and Landmark Incidents)
- How far a certificate vouches for the owner of a site (chapter 7, Cryptography and Trust Infrastructure)
- Why a classifier trained on a handful of examples cannot be trusted (chapter 22, Emerging Technologies)

<br clear="both">

<div dir="rtl">

## عن الأداة والكتاب

<a href="https://gulfcyber.3li.info/"><img src="about/books-ar.webp" width="360" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

برنامج بلغة بايثون يفحص الرابط المشبوه من ستة جوانب، ويعطي كل جانب درجة مع أسبابها.

الأداة من إعداد [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات يقود هندسة الأمن في إحدى كبرى المؤسسات المالية في الكويت، ويرأس لجانا لمخاطر الأمن السيبراني في القطاع المالي في الكويت والخليج العربي.

تستخدم معلومات الأداة في تحديث كتابه [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/).

لكل علامة في الشيفرة وزن وسبب، فإذا غير المحتالون عاداتهم تغيرت الأوزان، ودلت الكتاب على العلامات التي تستحق الشرح أولا.

- فحص الرابط المشبوه على مراحل، من الاسم إلى الشهادة وتاريخ التسجيل (الفصل 2، التهديدات والمهاجمون)
- حدود ما تثبته الشهادة عن صاحب الموقع (الفصل 5، التشفير)
- لماذا لا يوثق بنموذج تدرب على أمثلة قليلة (الفصل 18، الذكاء الاصطناعي وأمن المعلومات)

<br clear="both">

</div>
<!-- /about -->

## License

MIT, see [LICENSE](LICENSE).
