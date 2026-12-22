"""Everything here stays on this machine: VirusTotal, the certificate and DNS are stand-ins."""

import http.server
import json
import subprocess
import sys
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

import phishhunter
from phishhunter import CertificateAnalyzer, DomainReputationChecker, PhishHunter, URLAnalyzer

STATS = {'harmless': 60, 'malicious': 18, 'suspicious': 2, 'timeout': 5, 'undetected': 10}


@pytest.fixture
def virustotal(monkeypatch):
    """Answers like GET /api/v3/domains/{domain} in the documentation of VirusTotal"""
    asked = []

    class Double(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            asked.append((self.path, self.headers.get('x-apikey')))
            name = self.path.rsplit('/', 1)[-1]
            if self.headers.get('x-apikey') != 'KEY':
                code, body = 401, {'error': {'code': 'WrongCredentialsError', 'message': 'Wrong API key'}}
            elif name == 'unknown.example':
                code, body = 404, {'error': {'code': 'NotFoundError', 'message': 'Not found'}}
            else:
                stats = STATS if name == 'bad.example' else {**STATS, 'malicious': 0, 'suspicious': 0}
                code, body = 200, {'data': {'type': 'domain', 'id': name, 'attributes': {'last_analysis_stats': stats}}}
            self.send_response(code)
            self.send_header('content-type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps(body).encode())

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Double)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setattr(DomainReputationChecker, 'VIRUSTOTAL',
                        f'http://127.0.0.1:{server.server_port}/api/v3/domains/')
    yield asked
    server.shutdown()


def test_virustotal_v3_gives_the_share_of_engines_that_flag_a_name(virustotal):
    check = DomainReputationChecker({'virustotal': 'KEY'})._check_virustotal
    assert check('bad.example') == (20 / 90, ['virustotal_detection_20_90'])
    assert check('good.example') == (0.0, [])
    assert check('unknown.example') == (0.0, [])
    assert virustotal[0] == ('/api/v3/domains/bad.example', 'KEY')  # the key is not in the address


def test_a_wrong_key_is_an_error_and_not_a_clean_name(virustotal):
    with pytest.raises(phishhunter.requests.HTTPError) as error:
        DomainReputationChecker({'virustotal': 'WRONG'})._check_virustotal('bad.example')
    assert 'WRONG' not in str(error.value)


def certificate(monkeypatch, days, age, names=1):
    """What ssl gives for a certificate that lives so many days and is so many days old"""
    start = datetime.now(timezone.utc) - timedelta(days=age, minutes=1)
    end = start + timedelta(days=days, seconds=-1)  # as Let's Encrypt writes it
    stamp = '%b %d %H:%M:%S %Y GMT'
    cert = {
        'issuer': ((('countryName', 'US'),), (('organizationName', "Let's Encrypt"),), (('commonName', 'E7'),)),
        'notBefore': start.strftime(stamp), 'notAfter': end.strftime(stamp),
        'subjectAltName': tuple(('DNS', f'n{i}.example') for i in range(names)),
    }

    class Wire:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def getpeercert(self):
            return cert

    reached = []
    monkeypatch.setattr(phishhunter.socket, 'create_connection',
                        lambda address, timeout: reached.append((address, timeout)) or Wire())
    monkeypatch.setattr(phishhunter.ssl.SSLContext, 'wrap_socket', lambda *a, **k: Wire())
    return reached


@pytest.mark.parametrize('days', [90, 64, 45, 6])
@pytest.mark.parametrize('age', [0, 2, 30])
def test_an_ordinary_lets_encrypt_certificate_adds_nothing(monkeypatch, days, age):
    certificate(monkeypatch, days, min(age, days - 1))
    assert CertificateAnalyzer().analyze_certificate('https://shop.example/') == (0.0, [])


def test_what_still_counts_on_a_certificate(monkeypatch):
    certificate(monkeypatch, 200, 2, names=6)
    assert CertificateAnalyzer().analyze_certificate('https://shop.example/')[1] == [
        'newly_issued_certificate', 'excessive_san_entries']


def test_the_name_is_read_without_port_and_user(monkeypatch):
    reached = certificate(monkeypatch, 90, 30)
    CertificateAnalyzer(timeout=3).analyze_certificate('https://user@shop.example:8443/login')
    assert reached == [(('shop.example', 8443), 3)]
    assert 'suspicious_tld_.tk' in URLAnalyzer().analyze('https://shop.example.tk:8443/')[1]


def test_a_name_without_a_mail_server_is_not_a_failed_question(monkeypatch):
    resolver = phishhunter.dns.resolver

    def resolve(name, kind, **_):
        if kind == 'MX':
            raise resolver.NoAnswer()
        return ['192.0.2.7']

    monkeypatch.setattr(resolver, 'resolve', resolve)
    assert phishhunter.DNSAnalyzer().analyze_dns('https://bank.example/') == (0.1, ['no_mx_records'])


def test_every_setting_does_something(tmp_path):
    config = tmp_path / 'config.json'
    config.write_text(json.dumps({'detection_settings': {'timeout': 3}, 'phishing_keywords': ['Hisabi']}))
    hunter = PhishHunter(str(config))
    settings = hunter.config['detection_settings']
    assert (settings['timeout'], settings['confidence_threshold'], settings['max_workers']) == (3, 0.3, 5)
    assert {hunter.domain_checker.timeout, hunter.cert_analyzer.timeout, hunter.dns_analyzer.timeout} == {3}
    assert hunter.url_analyzer.analyze('https://hisabi-login.example/')[1] == ['phishing_keyword_hisabi']
    assert set(hunter.config['api_keys']) == {'virustotal'}


def test_the_threshold_of_the_file_holds_on_the_command_line(tmp_path, monkeypatch, capsys):
    config = tmp_path / 'config.json'
    config.write_text(json.dumps({'detection_settings': {'confidence_threshold': 0.2}}))
    for side in ('DomainReputationChecker.check_domain', 'CertificateAnalyzer.analyze_certificate',
                 'WHOISAnalyzer.analyze_domain', 'DNSAnalyzer.analyze_dns'):
        owner, method = side.split('.')
        monkeypatch.setattr(getattr(phishhunter, owner), method, lambda self, url: (0.5, []))

    def run(*args):
        monkeypatch.setattr('sys.argv', ['phishhunter', '-c', str(config), *args, 'https://bank.example/'])
        phishhunter.main()
        return '1 of 1 above the threshold' in capsys.readouterr().out

    assert run()
    assert not run('--threshold', '0.9')


def site(monkeypatch, days, owner, mail):
    """A site that answers: so many days old, with this name as its owner, with or without a mail server"""
    certificate(monkeypatch, 90, 20)
    monkeypatch.setattr(phishhunter.whois, 'whois', lambda name: SimpleNamespace(
        creation_date=datetime.now() - timedelta(days=days), registrar=None, registrant_name=owner, registrant_country=None))
    resolver = phishhunter.dns.resolver

    def resolve(name, kind, **_):
        if kind == 'MX' and not mail:
            raise resolver.NoAnswer()
        return ['203.0.113.24']

    monkeypatch.setattr(resolver, 'resolve', resolve)


def test_an_ordinary_lure_is_above_the_threshold_and_an_old_shop_is_not(monkeypatch):
    pytest.importorskip('sklearn')
    site(monkeypatch, 6, 'Domain Privacy Service', mail=False)
    lure = PhishHunter().analyze_url('https://secure.verify.parcel-fee.pay.example/login')
    assert lure.is_phishing and round(lure.confidence_score, 2) == 0.33
    assert lure.details['certificate_analysis'] == {'score': 0.0, 'risks': []}  # its certificate is in order
    site(monkeypatch, 3300, 'The Old Bakery', mail=True)
    shop = PhishHunter().analyze_url('https://www.old-bakery.example/')
    assert not shop.is_phishing and shop.confidence_score < 0.1


def test_long_reasons_break_under_their_own_column():
    found = {'score': 0.4, 'risks': [f'phishing_keyword_{word}' for word in ('secure', 'account', 'verify')]}
    lines = phishhunter.side_line('url_analysis', found, 80).split('\n')
    assert len(lines) == 2 and max(map(len, lines)) <= 80
    assert lines[0].index('phishing_') == lines[1].index('phishing_')
    assert '\n' not in phishhunter.side_line('url_analysis', found)  # into a file or a pipe: one line for a side


@pytest.mark.parametrize('verbose', [False, True])
def test_the_steps_are_on_the_screen_only_when_asked_for(tmp_path, verbose):
    program = Path(phishhunter.__file__).resolve()
    run = subprocess.run([sys.executable, str(program), '-f', 'nothing.txt', *(['-v'] if verbose else [])],
                         cwd=tmp_path, capture_output=True, text=True)
    assert 'File not found: nothing.txt' in run.stderr
    assert ('initialized' in run.stderr) is verbose
    assert 'initialized' in (tmp_path / 'phishhunter.log').read_text()
