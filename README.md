# <img src="about/mark.svg" width="36" height="36" alt="" align="center"> PhishHunter

<!-- film -->
![Ten seconds of PhishHunter: an old bakery scores 0.06, then a parcel fee scores 0.33, with what each of the six sides found](about/flow.gif)

Looks at a suspicious link from six sides and explains its score.

**[How it works](https://github.3li.info/phishhunter/)** | [بالعربية](#بالعربية)
<!-- /film -->

It is a single Python file for the command line, and your own code can call it too.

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
## In my textbook

<a href="https://cyberingulf.3li.info/"><img src="about/books-en.webp" width="280" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

My textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/), takes three things from this tool: the order of the examination, from the name to the day it was registered, in chapter 2, how far a certificate vouches for anyone in chapter 7, and in chapter 22 a model that saw too few examples to be trusted.

PhishHunter is the work of [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait. [My other tools](https://github.3li.info/)

<br clear="both">

<div dir="rtl">

## بالعربية

<!-- film-ar -->
يفحص الرابط المشبوه من ستة جوانب ويشرح درجته.

**[شرحها](https://github.3li.info/phishhunter/ar/)**
<!-- /film-ar -->

<a href="https://gulfcyber.3li.info/"><img src="about/books-ar.webp" width="280" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

تنتقل من هذه الأداة إلى كتابي [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/) ثلاثة أشياء، هي ترتيب الفحص من الاسم إلى يوم تسجيله في الفصل الثاني، وحدود ما تثبته الشهادة في الفصل الخامس، وفي الفصل الثامن عشر مثال على نموذج لا يوثق به لقلة ما تدرب عليه.

&rlm;PhishHunter من عمل [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات في الكويت، و[هذه بقية أدواتي](https://github.3li.info/ar/).

<br clear="both">

</div>
<!-- /about -->

## License

MIT, see [LICENSE](LICENSE).
