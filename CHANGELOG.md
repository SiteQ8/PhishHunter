# Changelog

## Unreleased

- The default threshold is 0.3. It was 0.7, which a mean of six scores hardly ever reaches: a site six days old, with a hidden owner and three words of a lure in its name, has 0.33 and was reported as below the threshold. A threshold in your own settings holds as before
- The terminal shows the result alone. The steps are in `phishhunter.log`, and on the screen with `-v`
- Long reasons break under their own column
- A name without a mail server is reported as `no_mx_records`. It was reported as a failed DNS question, with the same 0.1

## 1.1.0, 22 December 2026

The certificate side scores lower than before for most sites, so a mean score from 1.0.0 cannot be compared with a new one.

- A certificate from Let's Encrypt adds no points any more. A short life and a free issuer are gone from the score, and a new certificate counts only when it was made to last more than 100 days
- VirusTotal is asked through version 3 of its API, with the key in a header. The old request read a field that the domain report does not have, so a key never changed a score, and it carried the key in the address
- `timeout` and `phishing_keywords` do what they say, and the keys of two services that were never called are removed
- A settings file can hold one value and leave out the rest
- The threshold in the settings holds on the command line too, unless `--threshold` is given
- A port or a user name in a link no longer hides the name of the site from the checks

## 1.0.0

First version.
