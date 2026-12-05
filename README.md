# bolt11-check

Decode and validate BOLT 11 Lightning invoices offline with Bech32 checksum, tagged-field, feature-bit, and secp256k1 signature recovery checks.

[![Checks](https://github.com/bde-labs/bolt11-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/bolt11-check/actions/workflows/checks.yml) ![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.12+, zero dependencies):

```sh
# Run without installing
uvx --from git+https://github.com/bde-labs/bolt11-check bolt11-check path/to/invoices.json

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/bolt11-check
bolt11-check --json --now 1700000000 path/to/invoices.json

# Or clone the repository and run the module on bundled BOLT 11 test vectors
git clone https://github.com/bde-labs/bolt11-check.git && cd bolt11-check
python3 -B -m bolt11_check samples/vectors.json
python3 -B -m bolt11_check --json samples/vectors.json
bash check
```

Example summary tail for `samples/vectors.json`:

```text
samples/vectors.json:29 invalid s-count
  amount=2000000000 timestamp=1496314658 expiry=3600 min_final_cltv=18 pubkey=0212cfa0137a4bfa5b76de84c3a89ceff01c5f22d0dbf1360258000b8372a58e70 features=16640
  [error] s-count: expected=exactly 1 s field found=0
summary: checked=31 valid=16 invalid=15 mismatches=0 errors=19 warnings=0 infos=0
```

## Scope and non-goals

An engineering demo decoder for public BOLT 11 test vectors. It is not a wallet and never pays, routes, signs, advises, or evaluates any node, token, or price. It runs offline with Python 3.12 or newer and has no dependencies.

BOLT 1 UTF-8 control-character rules for `d`, route-hint (`r`) decoding, fallback (`f`) address decoding, and BOLT 9 transitive feature dependencies are not checked.

## CLI and exit codes

Run `python3 -B -m bolt11_check [--json] [--now UNIX_SECONDS] FILE...` (or `bolt11-check` when installed) with JSON files containing lists of objects with an `invoice` string. Optional `description` and expected `valid` fields are supported. `--now` reports expiry against an explicit Unix timestamp. Run `bash check` to test.

Exit codes: 0 means every result matches its expected validity (or is valid when no expectation is provided); 1 means at least one mismatch; 2 means invalid arguments, input, or schema.

## Checks

| Checks | Rules |
| --- | --- |
| Encoding | Bech32 case, separator, character set, checksum and minimum length |
| Invoice | Network prefix, amount, field lengths, required field counts and description choice |
| Features | Unknown required even bits; nonminimal integer fields produce warnings |
| Signature | secp256k1 recovery, payee key match and high-S restriction with a payee key |
| Time | Expiration is informational when `--now` is supplied |

## Attribution

`samples/vectors.json` is verbatim and `samples/fail.json` is modified by flipping three `valid` flags at indices 0, 16, and 30, from [lightning/bolts invoice test vectors](https://github.com/lightning/bolts/blob/191462825/bolt11/invoice-test.json), commit `191462825`, Creative Commons Attribution 4.0 International (CC BY 4.0).

## Contributing

Bug reports and synthetic fixtures are welcome. Open an [issue](https://github.com/bde-labs/bolt11-check/issues) or start a [discussion](https://github.com/bde-labs/bolt11-check/discussions). Run `bash check` from the repository root to verify all tests offline.
