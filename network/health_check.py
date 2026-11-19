"""Fixed HTTP check. Run inside h1:  mininet> h1 python3 network/health_check.py"""
from urllib.error import URLError
from urllib.request import urlopen

HEALTH_CHECK_URL = "http://10.0.0.2/"
EXPECTED_BODY = "Hello from Host 2"


def main():
    try:
        with urlopen(HEALTH_CHECK_URL, timeout=5) as response:
            body = response.read().decode("utf-8").strip()
    except (URLError, TimeoutError) as error:
        print(f"HTTP check failed: {error}")
        return 1

    if body != EXPECTED_BODY:
        print(f"Unexpected response: {body!r}")
        return 1

    print(f"HTTP check passed: {body}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
