"""SGQR / EMVCo Merchant-Presented QR payload for PayNow (tech doc 8.4.3).

The payload is a list of tag-length-value fields ending in tag 63, a CRC-16
checksum over everything before it, so a damaged or edited payload is caught.
"""
from __future__ import annotations


def crc16(data: str) -> str:
    """CRC-16/CCITT-FALSE (poly 0x1021, init 0xFFFF), as EMVCo specifies."""
    crc = 0xFFFF
    for byte in data.encode("utf-8"):
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) if crc & 0x8000 else crc << 1
            crc &= 0xFFFF
    return f"{crc:04X}"


def tlv(tag: str, value: str) -> str:
    if len(value) > 99:
        raise ValueError(f"field {tag} too long")
    return f"{tag}{len(value):02d}{value}"


def build(*, uen: str, amount_cents: int, merchant_name: str, reference: str, expiry_yyyymmdd: str,
          city: str = "Singapore") -> str:
    paynow = (tlv("00", "SG.PAYNOW") + tlv("01", "2") + tlv("02", uen)   # proxy type 2 = UEN
              + tlv("03", "0") + tlv("04", expiry_yyyymmdd))               # 03 = amount not editable
    body = (tlv("00", "01") + tlv("01", "12")                              # 12 = dynamic QR (one payment)
            + tlv("26", paynow) + tlv("52", "0000") + tlv("53", "702")     # 702 = SGD
            + tlv("54", f"{amount_cents / 100:.2f}") + tlv("58", "SG")
            + tlv("59", merchant_name[:25]) + tlv("60", city[:15])
            + tlv("62", tlv("01", reference)) + "6304")
    return body + crc16(body)


def _fields(s: str) -> dict[str, str]:
    out, i = {}, 0
    while i < len(s):
        tag, size = s[i:i + 2], int(s[i + 2:i + 4])
        out[tag] = s[i + 4:i + 4 + size]
        i += 4 + size
    return out


def parse(payload: str) -> dict:
    """Check the CRC, then return the fields a banking app needs. Raises ValueError if invalid."""
    payload = payload.strip()
    if len(payload) < 8 or payload[-8:-4] != "6304" or crc16(payload[:-4]) != payload[-4:].upper():
        raise ValueError("QR checksum (CRC-16) does not match: the code is damaged or was changed")
    try:
        f = _fields(payload[:-8])
        paynow, extra = _fields(f["26"]), _fields(f["62"])
        return {"merchant_name": f["59"], "uen": paynow["02"], "amount_cents": round(float(f["54"]) * 100),
                "currency": "SGD" if f["53"] == "702" else f["53"], "reference": extra["01"],
                "expiry": paynow.get("04"), "editable": paynow.get("03") == "1"}
    except (KeyError, ValueError) as e:
        raise ValueError("Not a valid PayNow QR payload") from e
