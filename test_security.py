from app import allowed,integrity
import hashlib
def test_access():
    assert not allowed({"sub":"a","role":"user"},"b")
    assert allowed({"sub":"a","role":"admin"},"b")
def test_integrity():
    d=hashlib.sha256(b"a").hexdigest()
    assert integrity(b"a",d) and not integrity(b"b",d)
