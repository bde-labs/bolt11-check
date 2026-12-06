"""Bech32 helpers and 5-bit packing."""
CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'

def polymod(values: list[int]) -> int:
    chk = 1
    for value in values:
        top = chk >> 25
        chk = ((chk & 0x1ffffff) << 5) ^ value
        for i, generator in enumerate((0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)):
            if (top >> i) & 1:
                chk ^= generator
    return chk

def expand(hrp: str) -> list[int]:
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]

def number(values: list[int]) -> int:
    result = 0
    for value in values:
        result = (result << 5) | value
    return result

def pack(values: list[int], pad: bool = False) -> bytes:
    bits = len(values) * 5
    value = number(values)
    if pad:
        shift = (-bits) % 8
        return (value << shift).to_bytes((bits + 7) // 8, 'big')
    return (value >> (bits % 8)).to_bytes(bits // 8, 'big')

def pack_bytes(values: list[int]) -> bytes | None:
    bits = len(values) * 5
    rem = bits % 8
    if rem >= 5:
        return None
    if rem and (values[-1] & ((1 << rem) - 1)):
        return None
    return (number(values) >> rem).to_bytes(bits // 8, 'big')
