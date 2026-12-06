"""Audit BOLT 11 invoice strings without external dependencies."""
import hashlib
from fractions import Fraction
from typing import Any
from . import bech32
from .secp256k1 import N, HALF_N, recover_pubkey, verify_signature

KNOWN = {8, 9, 14, 15, 16, 17, 24, 25, 36, 37, 48, 49}

def check_invoice(invoice: str, now: int | None = None) -> dict[str, Any]:
    result: dict[str, Any] = dict(prefix=None, amount_msat=None, timestamp=None, expiry=None, min_final_cltv=None, features_int=None, feature_bits=[], metadata_hex=None, recovered_pubkey=None, n_pubkey=None, findings=[])
    findings = result['findings']
    def finding(rule: str, expected: Any, found: Any, severity: str = 'error') -> None:
        findings.append(dict(rule_id=rule, severity=severity, expected=expected, found=found))
    def finish() -> dict[str, Any]:
        result['rule_ids'] = [f['rule_id'] for f in findings]
        result['valid'] = not any(f['severity'] == 'error' for f in findings)
        return result
    if any('A' <= c <= 'Z' for c in invoice) and any('a' <= c <= 'z' for c in invoice):
        finding('bech32-case', 'single case', 'mixed case')
    folded = ''.join(chr(ord(c)+32) if 'A' <= c <= 'Z' else c for c in invoice)
    sep = folded.rfind('1')
    if sep <= 0:
        finding('bech32-separator', 'nonempty HRP and separator', 'missing or empty HRP')
        return finish()
    hrp, data = folded[:sep], folded[sep+1:]
    bad_hrp = sorted(set(c for c in hrp if not 33 <= ord(c) <= 126))
    bad_data = sorted(set(c for c in data if c not in bech32.CHARSET))
    if bad_hrp or bad_data:
        finding('bech32-charset', 'printable ASCII HRP and Bech32 data', f'HRP={bad_hrp!r} data={bad_data!r}')
    vals = [bech32.CHARSET.index(c) for c in data] if not bad_data else []
    if not bad_hrp and not bad_data and len(vals) >= 6 and bech32.polymod(bech32.expand(hrp)+vals) != 1:
        finding('bech32-checksum', 'Bech32 checksum', 'mismatch')
    if len(data) < 117:
        finding('too-short', 'at least 117 data characters', len(data))
    if not bad_hrp:
        prefix = next((p for p in ('lnbcrt','lntbs','lnbc','lntb') if hrp.startswith(p)), None)
        result['prefix'] = prefix
        if prefix is None:
            finding('prefix', 'known Lightning prefix', hrp)
        else:
            part = hrp[len(prefix):]
            if part:
                mult = part[-1] if 'a' <= part[-1] <= 'z' else None
                digits = part[:-1] if mult else part
                if mult and mult not in 'munp': finding('multiplier', 'm, u, n or p', mult)
                good = bool(digits) and len(digits) <= 4300 and '1' <= digits[0] <= '9' and all('0' <= c <= '9' for c in digits)
                if not good: finding('amount-form', 'positive decimal without leading zero', digits)
                sub = mult == 'p' and good and digits[-1] != '0'
                if sub: finding('sub-msat', 'whole millisatoshis', part)
                if good and not sub and (mult is None or mult in 'munp'):
                    factor = {None: 10**11, 'm': 10**8, 'u': 10**5, 'n': 100, 'p': Fraction(1,10)}[mult]
                    result['amount_msat'] = int(int(digits)*factor)
    if bad_data or len(data) < 117: return finish()
    result.update(timestamp=bech32.number(vals[:7]), expiry=3600, min_final_cltv=18)
    tagged = vals[7:-110]
    counts = dict.fromkeys('psdh', 0)
    seen = set()
    pos = 0
    while pos < len(tagged):
        if len(tagged)-pos < 3:
            finding('field-length', 'complete field header', len(tagged)-pos); break
        tag = bech32.CHARSET[tagged[pos]]
        length = tagged[pos+1]*32 + tagged[pos+2]
        pos += 3
        if pos+length > len(tagged):
            finding('field-length', f'{tag} payload length {length}', len(tagged)-pos); break
        field = tagged[pos:pos+length]; pos += length
        if tag in counts: counts[tag] += 1
        fixed = {'p':52, 's':52, 'h':52, 'n':53}
        if tag in fixed and length != fixed[tag]:
            finding('field-length', f'{tag} length {fixed[tag]}', length)
        packed_field = None
        if (tag in fixed and length == fixed[tag]) or tag in 'dmr':
            packed_field = bech32.pack_bytes(field)
            if packed_field is None:
                finding('field-padding', f'zero-padded byte-aligned {tag} field', f'len={length}')
        if tag == 'n' and packed_field is not None and result['n_pubkey'] is None: result['n_pubkey'] = packed_field.hex()
        if tag in 'xc9' and length and field[0] == 0: finding('nonminimal-field', f'minimal {tag} field', 'leading zero', 'warning')
        if tag in 'xcm9' and tag not in seen:
            seen.add(tag)
            if tag == 'x': result['expiry'] = bech32.number(field)
            if tag == 'c': result['min_final_cltv'] = bech32.number(field)
            if tag == 'm' and packed_field is not None: result['metadata_hex'] = packed_field.hex()
            if tag == '9':
                result['features_int'] = bech32.number(field)
                result['feature_bits'] = [i for i in range(result['features_int'].bit_length()) if result['features_int'] >> i & 1]
        if tag == '9':
            features = bech32.number(field)
            for bit in range(features.bit_length()):
                if features >> bit & 1 and bit % 2 == 0 and bit not in KNOWN: finding('feature-even-unknown', 'known even feature', bit)
    for tag in 'ps':
        if counts[tag] != 1: finding(f'{tag}-count', f'exactly 1 {tag} field', counts[tag])
    if (counts['d'], counts['h']) not in ((1,0),(0,1)): finding('d-xor-h', 'exactly one d or h field', f"d={counts['d']} h={counts['h']}")
    if now is not None and now > result['timestamp'] + result['expiry']: finding('expired', 'now <= timestamp + expiry', now, 'info')
    if not bad_hrp:
        z = int.from_bytes(hashlib.sha256(hrp.encode('ascii') + bech32.pack(vals[:-110], True)).digest(), 'big')
        sig = bech32.pack(vals[-110:-6])
        r, s, recid = int.from_bytes(sig[:32], 'big'), int.from_bytes(sig[32:64], 'big'), sig[64]
        key = recover_pubkey(z, r, s, recid)
        result['recovered_pubkey'] = key
        if result['n_pubkey'] is not None:
            if not verify_signature(result['n_pubkey'], z, r, s): finding('n-mismatch', result['n_pubkey'], key if key is not None else 'signature verification failed')
            if 1 <= s < N and s > HALF_N: finding('high-s-with-n', f's <= {HALF_N}', f's={s}')
        elif key is None:
            finding('sig-recover', 'recoverable signature', 'recovery failed')
    return finish()
