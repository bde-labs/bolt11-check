"""Minimal secp256k1 public key recovery."""
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
HALF_N = N // 2
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798, 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

Point = tuple[int, int] | None

def add(a: Point, b: Point) -> Point:
    if a is None: return b
    if b is None: return a
    x, y = a
    u, v = b
    if x == u and (y + v) % P == 0: return None
    slope = ((3*x*x)*pow(2*y, -1, P) if a == b else (v-y)*pow(u-x, -1, P)) % P
    w = (slope*slope-x-u) % P
    return w, (slope*(x-w)-y) % P

def multiply(k: int, point: Point) -> Point:
    result = None
    k %= N
    while k:
        if k & 1: result = add(result, point)
        point = add(point, point)
        k >>= 1
    return result

def recover_pubkey(z: int, r: int, s: int, recid: int) -> str | None:
    if recid not in (0, 1, 2, 3) or not 1 <= r < N or not 1 <= s < N: return None
    x = r + (N if recid & 2 else 0)
    if x >= P: return None
    y2 = (pow(x, 3, P) + 7) % P
    y = pow(y2, (P+1)//4, P)
    if y*y % P != y2: return None
    if y % 2 != recid % 2: y = P-y
    q = multiply(pow(r, -1, N), add(multiply(s, (x, y)), multiply(-z, G)))
    if q is None: return None
    return f'{2 + (q[1] & 1):02x}{q[0]:064x}'

def decompress_pubkey(pubkey_hex: str) -> Point:
    if len(pubkey_hex) != 66 or pubkey_hex[:2] not in ('02', '03'): return None
    try: x = int(pubkey_hex[2:], 16)
    except ValueError: return None
    if not 0 <= x < P: return None
    y2 = (pow(x, 3, P) + 7) % P
    y = pow(y2, (P+1)//4, P)
    if y*y % P != y2: return None
    if (y & 1) != (0 if pubkey_hex[:2] == '02' else 1): y = P - y
    return x, y

def verify_signature(pubkey_hex: str, z: int, r: int, s: int) -> bool:
    if not 1 <= r < N or not 1 <= s < N: return False
    q = decompress_pubkey(pubkey_hex)
    if q is None: return False
    s_inv = pow(s, -1, N)
    pt = add(multiply((z * s_inv) % N, G), multiply((r * s_inv) % N, q))
    return pt is not None and (pt[0] % N) == r
