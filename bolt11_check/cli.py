"""Command-line interface."""
import argparse
import json
import sys
from typing import Any, NoReturn
from .checker import check_invoice

def decimal_integer(value: str) -> int:
    digits = value[1:] if value.startswith(('+', '-')) else value
    if not digits or any(c < '0' or c > '9' for c in digits):
        raise argparse.ArgumentTypeError('expected a base-10 integer')
    return int(value)

def reject_constant(value: str) -> NoReturn:
    raise ValueError(f'invalid JSON constant: {value}')

def main(argv: list[str] | None = None) -> int:
    if hasattr(sys, 'set_int_max_str_digits'):
        sys.set_int_max_str_digits(0)
    parser = argparse.ArgumentParser(description='Audit BOLT 11 invoices offline', allow_abbrev=False)
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--now', type=decimal_integer)
    parser.add_argument('files', nargs='+')
    try: args = parser.parse_args(argv)
    except SystemExit as exc: return exc.code
    loaded = []
    for path in args.files:
        try:
            with open(path, encoding='utf-8') as source: entries = json.load(source, parse_constant=reject_constant)
            if not isinstance(entries, list): raise ValueError('expected a list')
            for entry in entries:
                if not isinstance(entry, dict): raise ValueError('expected an object')
                if not isinstance(entry.get('invoice'), str): raise ValueError('invoice must be a string')
                if 'description' in entry and not isinstance(entry['description'], str): raise ValueError('description must be a string')
                if 'valid' in entry and type(entry['valid']) is not bool: raise ValueError('valid must be a boolean')
            loaded.append(entries)
        except (OSError, UnicodeError, ValueError, RecursionError) as exc:
            print(f'{path}: {exc}', file=sys.stderr); return 2
    results = []
    for path, entries in zip(args.files, loaded):
        for index, entry in enumerate(entries):
            result = check_invoice(entry['invoice'], args.now)
            expected = entry.get('valid')
            result.update(file=path, index=index, description=entry.get('description'), expected_valid=expected, matched=(result['valid'] == expected if expected is not None else result['valid']))
            results.append(result)
    summary = dict(checked=len(results), valid=sum(r['valid'] for r in results), invalid=sum(not r['valid'] for r in results), mismatches=sum(not r['matched'] for r in results), errors=0, warnings=0, infos=0)
    for result in results:
        for finding in result['findings']: summary[{'error':'errors', 'warning':'warnings', 'info':'infos'}[finding['severity']]] += 1
    if args.json: print(json.dumps(dict(files=args.files, summary=summary, results=results)))
    else:
        for r in results:
            expected = '' if r['matched'] or r['expected_valid'] is None else f" (expected {'valid' if r['expected_valid'] else 'invalid'})"
            print(f"{r['file']}:{r['index']} {'valid' if r['valid'] else 'invalid'} {','.join(r['rule_ids']) or 'ok'}{expected}")
            def val(v: Any, none: str = 'none') -> str: return str(v) if v is not None else none
            metadata = '' if r['metadata_hex'] is None else f" metadata={r['metadata_hex']}"
            pubkey = r['n_pubkey'] if r['n_pubkey'] is not None and 'n-mismatch' not in r['rule_ids'] and 'bech32-charset' not in r['rule_ids'] else r['recovered_pubkey']
            print(f"  amount={val(r['amount_msat'], 'unspecified')} timestamp={val(r['timestamp'])} expiry={val(r['expiry'])} min_final_cltv={val(r['min_final_cltv'])} pubkey={val(pubkey)} features={val(r['features_int'])}{metadata}")
            for f in r['findings']: print(f"  [{f['severity']}] {f['rule_id']}: expected={f['expected']} found={f['found']}")
        print('summary: ' + ' '.join(f'{key}={value}' for key, value in summary.items()))
    return 1 if summary['mismatches'] else 0
