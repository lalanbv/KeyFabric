"""CodeQL negative fixture for static analysis only; never executed."""

import requests


requests.get("https://example.invalid/", verify=False)
