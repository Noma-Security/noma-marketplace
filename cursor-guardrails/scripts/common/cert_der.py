"""Minimal X.509 reader for the MDM ingestion certificate: subject CN, validity and SAN URIs.

Reads the DER structure only and never verifies a signature: the certificate store is the trust
boundary, as it is for the PowerShell read this replaces. Any structural problem
raises ValueError. Stdlib only, no f-strings/annotations - runs on any python3.
"""

import collections

_SEQUENCE = 0x30
_SET = 0x31
_OID = 0x06
_BOOLEAN = 0x01
_OCTET_STRING = 0x04
_UTC_TIME = 0x17
_GENERALIZED_TIME = 0x18
_BMP_STRING = 0x1E
_VERSION = 0xA0
_EXTENSIONS = 0xA3
_URI = 0x86

_OID_COMMON_NAME = b"\x55\x04\x03"
_OID_SUBJECT_ALT_NAME = b"\x55\x1d\x11"

Certificate = collections.namedtuple("Certificate", "common_name not_before not_after uris")


def _read(data, offset):
    """(tag, value, next offset) of the TLV at offset."""
    if offset + 2 > len(data):
        raise ValueError("truncated header")
    tag = data[offset]
    if tag & 0x1F == 0x1F:
        raise ValueError("multi-byte tag")
    length = data[offset + 1]
    offset += 2
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or count > 4 or offset + count > len(data):
            raise ValueError("bad length")
        length = int.from_bytes(data[offset:offset + count], "big")
        offset += count
    end = offset + length
    if end > len(data):
        raise ValueError("truncated value")
    return tag, data[offset:end], end


def _children(data):
    offset, out = 0, []
    while offset < len(data):
        tag, value, offset = _read(data, offset)
        out.append((tag, value))
    return out


def _first(items):
    if not items:
        raise ValueError("empty structure")
    return items[0]


def _expect(item, tag):
    if item[0] != tag:
        raise ValueError("unexpected tag 0x%02x" % item[0])
    return item[1]


def _time(item):
    tag, value = item
    text = value.decode("ascii", "replace")
    digits = text[:-1] if text.endswith("Z") else text
    if tag == _UTC_TIME and len(digits) == 12 and digits.isdigit():
        return ("19" if int(digits[:2]) >= 50 else "20") + digits
    if tag == _GENERALIZED_TIME and len(digits) == 14 and digits.isdigit():
        return digits
    raise ValueError("bad time")


def _common_name(name):
    for relative_name in _children(_expect((name[0], name[1]), _SEQUENCE)):
        for attribute in _children(_expect(relative_name, _SET)):
            parts = _children(_expect(attribute, _SEQUENCE))
            if len(parts) == 2 and parts[0] == (_OID, _OID_COMMON_NAME):
                tag, value = parts[1]
                return value.decode("utf-16-be" if tag == _BMP_STRING else "utf-8", "replace")
    return ""


def _san_uris(extensions):
    for extension in _children(_expect(_first(_children(extensions)), _SEQUENCE)):
        parts = _children(_expect(extension, _SEQUENCE))
        if not parts or parts[0] != (_OID, _OID_SUBJECT_ALT_NAME):
            continue
        value = parts[-1]
        names = _children(_expect(_first(_children(_expect(value, _OCTET_STRING))), _SEQUENCE))
        return [body.decode("ascii", "replace") for tag, body in names if tag == _URI]
    return []


def leading_element(data):
    """data cut after its first DER element: OpenSSL appends trust settings to a TRUSTED CERTIFICATE.
    ValueError when that element is malformed."""
    return data[:_read(data, 0)[2]]


def parse_cert(der):
    """The Certificate in a DER-encoded X.509 certificate; ValueError when it is malformed.
    not_before / not_after are YYYYMMDDHHMMSS UTC strings, so they compare as text."""
    tag, certificate, end = _read(der, 0)
    if tag != _SEQUENCE or end != len(der):
        raise ValueError("not a certificate")
    tbs = _children(_expect(_first(_children(certificate)), _SEQUENCE))
    if tbs and tbs[0][0] == _VERSION:
        tbs = tbs[1:]
    if len(tbs) < 6:
        raise ValueError("short tbsCertificate")
    validity = _children(_expect(tbs[3], _SEQUENCE))
    if len(validity) != 2:
        raise ValueError("bad validity")
    extensions = [value for item_tag, value in tbs[6:] if item_tag == _EXTENSIONS]
    return Certificate(common_name=_common_name(tbs[4]), not_before=_time(validity[0]),
                       not_after=_time(validity[1]), uris=_san_uris(extensions[0]) if extensions else [])

