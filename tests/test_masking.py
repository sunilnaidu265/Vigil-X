"""Unit tests for the masking/defang helpers.  Run:  python -m pytest  (or python tests/test_masking.py)"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vigilx import masking  # noqa: E402


def test_defang_domain():
    assert masking.defang_domain("cdn-sync.app") == "cdn-sync[.]app"


def test_defang_url():
    assert masking.defang_url("https://x.com/gate.php").startswith("hxxps://")
    assert "[.]" in masking.defang_url("http://evil.io/a")


def test_mask_ipv4():
    assert masking.mask_ipv4("185.220.101.45") == "185.220.xxx.xxx"
    assert masking.mask_ipv4("10.44.9.7", keep_octets=2) == "10.44.xxx.xxx"


def test_mask_email():
    out = masking.mask_email("bob.admin@corp.com")
    assert out.startswith("b") and out.endswith("n@corp.com") and "*" in out


def test_mask_user():
    assert masking.mask_user("svc_sql_prod").startswith("svc_")
    assert masking.mask_user("svc_sql_prod").endswith("*")


def test_mask_hash():
    h = "b2f41a9c73e0aabbccddeeff00112233445566778899aabbccddeeff00119d4c"
    assert masking.mask_hash(h).startswith("b2f41a9c73e0")
    assert masking.mask_hash(h).endswith("9d4c")


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok", name)
    print("all masking tests passed")
