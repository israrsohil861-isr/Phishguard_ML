# coding: utf-8
"""URL feature extraction compatible with the supplied 13-feature model.

IMPORTANT:
The feature meanings/order below are retained for compatibility with the
provided trained model. Changing feature definitions requires retraining and
re-evaluating the model on the original training pipeline.
"""

from datetime import datetime
from functools import lru_cache
import re
import socket
from contextlib import contextmanager
from urllib.parse import urlparse

import pandas as pd

try:
    import whois
except ImportError:
    whois = None


WHOIS_TIMEOUT = 4


@contextmanager
def _socket_timeout(seconds):
    # python-whois uses sockets internally. This is a process-wide default;
    # avoid running multiple WHOIS lookups concurrently in a threaded worker.
    old_timeout = socket.getdefaulttimeout()
    socket.setdefaulttimeout(seconds)
    try:
        yield
    finally:
        socket.setdefaulttimeout(old_timeout)


@lru_cache(maxsize=512)
def _cached_whois(domain):
    if whois is None:
        raise RuntimeError("python-whois is not installed.")
    with _socket_timeout(WHOIS_TIMEOUT):
        return whois.whois(domain)


class FeatureExtraction:
    def getProtocol(self, url):
        return urlparse(url).scheme

    def getDomain(self, url):
        return urlparse(url).netloc

    def getPath(self, url):
        return urlparse(url).path

    def havingIP(self, url):
        pattern = (
            r"(([01]?\d\d?|2[0-4]\d|25[0-5])\.){3}"
            r"([01]?\d\d?|2[0-4]\d|25[0-5])"
        )
        return 1 if re.search(pattern, url) else 0

    def long_url(self, url):
        length = len(url)
        return 0 if length < 54 else 2 if length <= 75 else 1

    def have_at_symbol(self, url):
        return 1 if "@" in url else 0

    def redirection(self, url):
        return 1 if "//" in urlparse(url).path else 0

    def prefix_suffix_separation(self, url):
        return 1 if "-" in urlparse(url).netloc else 0

    def sub_domains(self, url):
        # Retained exactly as in the supplied model's feature pipeline.
        dots = url.count(".")
        return 0 if dots < 3 else 2 if dots == 3 else 1

    def shortening_service(self, url):
        pattern = (
            r"(bit\.ly|goo\.gl|tinyurl\.com|ow\.ly|t\.co|bitly\.com|"
            r"is\.gd|buff\.ly|adf\.ly)"
        )
        return 1 if re.search(pattern, url, flags=re.IGNORECASE) else 0

    def web_traffic(self, url):
        """Legacy Alexa feature fallback.

        Alexa's old data.alexa.com endpoint is retired/unreliable. The
        original model expects this feature, so keep its historical neutral
        fallback (1) rather than injecting a different, incompatible signal.
        Retrain the model before replacing this feature with a modern source.
        """
        return 1

    def _whois(self, domain):
        return _cached_whois(domain)

    @staticmethod
    def _first_date(value):
        if isinstance(value, list):
            return value[0] if value else None
        return value

    def domain_registration_length(self, url):
        try:
            domain = urlparse(url).hostname
            if not domain:
                return 1

            data = self._whois(domain)
            expiration_date = self._first_date(data.expiration_date)
            if not expiration_date:
                return 1

            today = datetime.now(expiration_date.tzinfo) if getattr(
                expiration_date, "tzinfo", None
            ) else datetime.now()

            # Preserve the supplied model's feature calculation for now.
            registration_length = abs((expiration_date - today).days)
            return 1 if registration_length / 365 <= 1 else 0
        except Exception:
            return 1

    def age_domain(self, url):
        try:
            domain = urlparse(url).hostname
            if not domain:
                return 1

            data = self._whois(domain)
            creation_date = self._first_date(data.creation_date)
            expiration_date = self._first_date(data.expiration_date)

            if not creation_date or not expiration_date:
                return 1

            # PRESERVED for compatibility with the supplied model.
            # This is registration-period length, not true domain age.
            age_of_domain = abs((expiration_date - creation_date).days)
            return 1 if (age_of_domain / 30) < 6 else 0
        except Exception:
            return 1

    def dns_record(self, url):
        try:
            domain = urlparse(url).hostname
            if not domain:
                return 1

            # PRESERVED for compatibility: the supplied implementation uses
            # WHOIS availability as this model feature, despite its DNS name.
            self._whois(domain)
            return 0
        except Exception:
            return 1

    def statistical_report(self, url):
        hostname = urlparse(url).hostname or ""

        suspicious_keywords = (
            r"at\.ua|usa\.cc|baltazarpresentes\.com\.br|pe\.hu|esy\.es|"
            r"hol\.es|sweddy\.com|myjino\.ru|96\.lt|ow\.ly"
        )
        known_ips = r"146\.112\.61\.108|213\.174\.157\.151|121\.50\.168\.88"

        try:
            ip_address = socket.gethostbyname(hostname)
            if (
                re.search(suspicious_keywords, url, flags=re.IGNORECASE)
                or re.search(known_ips, ip_address)
            ):
                return 1
            return 0
        except (OSError, socket.gaierror):
            return 1

    def https_token(self, url):
        try:
            match = re.search(r"https?://", url, flags=re.IGNORECASE)
            if not match:
                return 0
            rest = url[match.end():]
            return 1 if re.search(r"https?", rest, flags=re.IGNORECASE) else 0
        except Exception:
            return 1


def getAttributess(url):
    fe = FeatureExtraction()
    features = {
        "Having_@_symbol": fe.have_at_symbol(url),
        "Having_IP": fe.havingIP(url),
        "Prefix_suffix_separation": fe.prefix_suffix_separation(url),
        "Redirection_//_symbol": fe.redirection(url),
        "Sub_domains": fe.sub_domains(url),
        "URL_Length": fe.long_url(url),
        "Age_Domain": fe.age_domain(url),
        "DNS_Record": fe.dns_record(url),
        "Domain_Registration_Length": fe.domain_registration_length(url),
        "HTTPS_Token": fe.https_token(url),
        "Statistical_Report": fe.statistical_report(url),
        "Tiny_URL": fe.shortening_service(url),
        "Web_Traffic": fe.web_traffic(url),
    }
    return pd.DataFrame([features])
