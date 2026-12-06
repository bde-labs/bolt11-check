import contextlib
import io
import json
import unittest
from unittest.mock import patch, mock_open
from bolt11_check import check_invoice, bech32, cli
from bolt11_check.secp256k1 import G, N, HALF_N, multiply, recover_pubkey, verify_signature
import hashlib

with open('samples/vectors.json', encoding='utf-8') as f:
    V = json.load(f)

def field(tag, vals):
    return [bech32.CHARSET.index(tag), len(vals)//32, len(vals)%32] + vals

def invoice(tags, hrp='lnbc', sig=None):
    vals = [0]*7 + tags + (sig if sig is not None else [0]*104)
    check = bech32.polymod(bech32.expand(hrp)+vals+[0]*6)^1
    vals += [(check >> (5*(5-i))) & 31 for i in range(6)]
    return hrp+'1'+''.join(bech32.CHARSET[v] for v in vals)

def required():
    return field('p',[0]*52)+field('s',[0]*52)+field('d',[])

def run_cli(args, contents=None):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        if contents is None: code = cli.main(args)
        else:
            with patch('builtins.open', mock_open(read_data=contents)): code = cli.main(args)
    return code, out.getvalue(), err.getvalue()

class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.results = [check_invoice(v['invoice']) for v in V]
    def test_all_31_published_vectors_match_valid_flags(self):
        self.assertEqual([r['valid'] for r in self.results], [v['valid'] for v in V])
        self.assertEqual(sum(len([f for f in r['findings'] if f['severity']=='error']) for r in self.results),18)
        self.assertEqual(sum(r['valid'] for r in self.results),16)
    def test_invalid_vector_exact_rule_sets(self):
        expected = [['feature-even-unknown'],['field-length'],['p-count'],['p-count'],['p-count'],['s-count'],['bech32-checksum','s-count'],['bech32-separator'],['bech32-case','s-count'],['sig-recover'],['too-short'],['multiplier'],['sub-msat'],['s-count'],['s-count','high-s-with-n']]
        self.assertEqual([r['rule_ids'] for r in self.results[16:]],expected)
        self.assertEqual(self.results[16]['findings'][0]['found'],100)
    def test_exact_amounts_msat(self):
        for i, amount in {0:None,1:250000000,3:2000000000,4:2000000000,11:2500000000,14:1000000000,10:967878534}.items(): self.assertEqual(self.results[i]['amount_msat'],amount)
        for hrp, amount in [('lntbs10p',1),('lnbcrt1n',100),('lnbc1',100000000000)]: self.assertEqual(check_invoice(invoice([],hrp))['amount_msat'],amount)
    def test_fields_timestamps_features_metadata_and_unknown_tags(self):
        self.assertEqual((self.results[1]['expiry'], self.results[1]['features_int'], self.results[1]['feature_bits']),(60,16640,[8,14]))
        self.assertEqual(tuple(self.results[10][k] for k in ('timestamp','expiry','min_final_cltv')),(1572468703,604800,10))
        for i in (11,12): self.assertEqual(self.results[i]['feature_bits'],[8,14,99])
        self.assertTrue(self.results[13]['valid'])
        self.assertEqual((self.results[14]['feature_bits'],self.results[14]['metadata_hex']),([8,14,48],'01fafaf0'))
        for i in list(range(10))+list(range(11,16)): self.assertEqual(self.results[i]['timestamp'],1496314658)
        self.assertEqual(self.results[30]['timestamp'],2096314658)
    def test_recovered_pubkeys_and_vector_30_low_s_twin(self):
        key='03e7156ae33b0a208d0744199163177e909e80176e55d97a2f221ede0f934dd9ad'
        for r in self.results[:15]: self.assertEqual(r['recovered_pubkey'],key)
        self.assertEqual(self.results[15]['recovered_pubkey'],'02d0139ce7427d6dfffd26a326c18be754ef1e64672b42694ba5b23ef6e6e7803d')
        self.assertEqual(self.results[30]['recovered_pubkey'],'02bcdc164290f13d28e82d91a94bfbc330cff3f1fc5dad7d36c3f3de815e4cd151')
        hrp,data=V[30]['invoice'].split('1',1); vals=[bech32.CHARSET.index(c) for c in data]; sig=bech32.pack(vals[-110:-6]); z=int.from_bytes(hashlib.sha256(hrp.encode()+bech32.pack(vals[:-110],True)).digest(),'big')
        self.assertEqual(recover_pubkey(z,int.from_bytes(sig[:32],'big'),N-int.from_bytes(sig[32:64],'big'),sig[64]),key)
    def test_bech32_separator_and_charset_fail_closed(self):
        for s in ('','1abc'): self.assertIn('bech32-separator',check_invoice(s)['rule_ids'])
        for s in ('lnbcé1'+'q'*117,'LNBCİ1'+'Q'*117):
            r=check_invoice(s); self.assertEqual(r['rule_ids'].count('bech32-charset'),1); self.assertNotIn('sig-recover',r['rule_ids']); self.assertIsNone(r['prefix'])
        self.assertEqual(check_invoice('lnbc1!')['rule_ids'],['bech32-charset','too-short'])
        self.assertIn('too-short',check_invoice('lnbc1q')['rule_ids'])
    def test_hrp_prefix_and_amount_form_branches(self):
        self.assertIn('prefix',check_invoice('zz1q')['rule_ids'])
        for h in ('lnbc01m','lnbc0','lnbcm','lnbc2a0m','lnbc25!','lnbc'+'9'*4301): self.assertIn('amount-form',check_invoice(h+'1q')['rule_ids'])
    def test_tagged_field_truncation_fixed_lengths_and_d_xor_h(self):
        for t in ([1],[1,2],[1,0,5,0]): self.assertIn('field-length',check_invoice(invoice(required()+t))['rule_ids'])
        for tag in ('p','s','h'):
            tags=field('p',[0]*(51 if tag=='p' else 52))+field('s',[0]*(51 if tag=='s' else 52))+(field('h',[0]*51) if tag=='h' else field('d',[]))
            r=check_invoice(invoice(tags)); self.assertIn('field-length',r['rule_ids']); self.assertNotIn('p-count',r['rule_ids']); self.assertNotIn('s-count',r['rule_ids'])
        for ds,hs in ((0,0),(1,1),(2,0),(0,2)):
            tags=field('p',[0]*52)+field('s',[0]*52)+field('d',[31,28])*ds+field('h',[0]*52)*hs
            self.assertIn('d-xor-h',check_invoice(invoice(tags))['rule_ids'])
        check_invoice(invoice(required()+field('d',[31,28])))
    def test_nonminimal_warning_and_multiple_even_features(self):
        with patch('bolt11_check.checker.recover_pubkey',return_value='key'):
            r=check_invoice(invoice(required()+field('x',[0,1])+field('c',[0,1])+field('9',[0,2])))
            self.assertTrue(r['valid']); self.assertEqual([f['severity'] for f in r['findings']],['warning']*3)
            r=check_invoice(invoice(required()+field('9',[5])))
            self.assertEqual([f['found'] for f in r['findings'] if f['rule_id']=='feature-even-unknown'],[0,2])
    def test_now_expiry_boundary_and_info_severity(self):
        self.assertNotIn('expired',check_invoice(V[1]['invoice'],1496314718)['rule_ids'])
        r=check_invoice(V[1]['invoice'],1496314719); self.assertTrue(r['valid']); self.assertEqual(r['findings'][-1]['severity'],'info')
        self.assertEqual(run_cli(['--now','1496314719','samples/vectors.json'])[0],0)
    def test_signature_recovery_edge_cases_and_valid_n(self):
        for r,s,rec in ((1,1,4),(0,1,0),(1,0,0),(N,1,0),(1,N,0)): self.assertIsNone(recover_pubkey(1,r,s,rec))
        priv = 7
        pub_pt = multiply(priv, G)
        key = f'{2 + (pub_pt[1] & 1):02x}{pub_pt[0]:064x}'
        raw=bytes.fromhex(key); n=int.from_bytes(raw,'big')<<1; nv=[(n>>(5*(52-i)))&31 for i in range(53)]
        tags=required()+field('n',nv)
        hrp = 'lnbc'
        body = [0]*7 + tags
        z = int.from_bytes(hashlib.sha256(hrp.encode('ascii') + bech32.pack(body, True)).digest(), 'big')
        k = 11
        r_pt = multiply(k, G)
        r_val = r_pt[0] % N
        s_val = (pow(k, -1, N) * (z + r_val * priv)) % N
        rec = r_pt[1] & 1
        if s_val > HALF_N:
            s_val = N - s_val
            rec ^= 1
        self.assertTrue(verify_signature(key, z, r_val, s_val))
        # Flipping recovery parity still verifies directly against explicit n per BOLT 11.
        for alt_rec in (rec, rec ^ 1, 4):
            sig = r_val.to_bytes(32, 'big') + s_val.to_bytes(32, 'big') + bytes([alt_rec])
            sv = int.from_bytes(sig, 'big')
            units = [(sv >> (5 * (103 - i))) & 31 for i in range(104)]
            inv = invoice(tags, sig=units)
            res = check_invoice(inv)
            self.assertTrue(res['valid'], alt_rec)
            self.assertEqual(res['rule_ids'], [], alt_rec)
            code, out, err = run_cli(['x'], json.dumps([{'invoice': inv}]))
            self.assertEqual((code, err), (0, ''), alt_rec)
            self.assertIn(f'pubkey={key}', out, alt_rec)
        sig=(1).to_bytes(32,'big')+(HALF_N+1).to_bytes(32,'big')+bytes([4]); sv=int.from_bytes(sig,'big'); units=[(sv>>(5*(103-i)))&31 for i in range(104)]
        bad_inv = invoice(tags,sig=units)
        r=check_invoice(bad_inv); self.assertEqual(r['rule_ids'],['n-mismatch','high-s-with-n'])
        code, out, err = run_cli(['x'], json.dumps([{'invoice': bad_inv}]))
        self.assertEqual((code, err), (1, ''))
        self.assertIn('pubkey=none', out)
    def test_nonzero_padding_and_unaligned_byte_fields_rejected(self):
        with patch('bolt11_check.checker.recover_pubkey', return_value='02' + '00'*32):
            for tag in ('p', 's', 'h'):
                p_vals = [0]*51 + ([1] if tag == 'p' else [0])
                s_vals = [0]*51 + ([1] if tag == 's' else [0])
                desc = field('h', [0]*51 + [1]) if tag == 'h' else field('d', [])
                r = check_invoice(invoice(field('p', p_vals) + field('s', s_vals) + desc))
                self.assertIn('field-padding', r['rule_ids'], tag)
                self.assertFalse(r['valid'], tag)
            # Nonzero padding bit on 53-word n field rejects and does not decode n_pubkey.
            bad_n = [0]*52 + [1]
            r = check_invoice(invoice(required() + field('n', bad_n)))
            self.assertIn('field-padding', r['rule_ids'])
            self.assertIsNone(r['n_pubkey'])
            # Nonzero padding or unaligned 5-bit length on m, d, r rejects and does not decode metadata.
            for bad_m in ([0], [0, 1]):
                r = check_invoice(invoice(required() + field('m', bad_m)))
                self.assertIn('field-padding', r['rule_ids'], bad_m)
                self.assertIsNone(r['metadata_hex'], bad_m)
            for tag, bad_vals in (('d', [0]), ('d', [0, 1]), ('r', [0]), ('r', [0, 1])):
                tags = field('p', [0]*52) + field('s', [0]*52) + (field('d', bad_vals) if tag == 'd' else field('d', []) + field('r', bad_vals))
                r = check_invoice(invoice(tags))
                self.assertIn('field-padding', r['rule_ids'], (tag, bad_vals))
    def test_cli_text_json_and_exit_codes(self):
        code, out, err = run_cli(['samples/vectors.json'])
        self.assertEqual((code, err), (0, ''))
        self.assertIn('samples/vectors.json:0 valid ok', out)
        self.assertIn('amount=unspecified timestamp=1496314658 expiry=3600', out)
        self.assertIn('[error] feature-even-unknown:', out)
        self.assertIn('summary: checked=31 valid=16 invalid=15 mismatches=0 errors=18 warnings=0 infos=0', out)
        code, out, err = run_cli(['--json','samples/vectors.json'])
        self.assertEqual((code, err), (0, ''))
        data = json.loads(out)
        self.assertEqual(set(data), {'files', 'summary', 'results'})
        self.assertEqual(data['files'], ['samples/vectors.json'])
        self.assertEqual(data['summary'], dict(checked=31, valid=16, invalid=15, mismatches=0, errors=18, warnings=0, infos=0))
        self.assertEqual(len(data['results']), 31)
        self.assertEqual(set(data['results'][0]), {'file', 'index', 'description', 'expected_valid', 'valid', 'matched', 'prefix', 'amount_msat', 'timestamp', 'expiry', 'min_final_cltv', 'features_int', 'feature_bits', 'metadata_hex', 'recovered_pubkey', 'n_pubkey', 'rule_ids', 'findings'})
        self.assertEqual((data['results'][0]['file'], data['results'][0]['index'], data['results'][0]['expected_valid'], data['results'][0]['valid'], data['results'][0]['matched']), ('samples/vectors.json', 0, True, True, True))
        self.assertEqual(set(data['results'][16]['findings'][0]), {'rule_id', 'severity', 'expected', 'found'})
        self.assertEqual(run_cli(['samples/fail.json'])[0],1)
        self.assertEqual(run_cli(['x'],'[]')[0],0)
        self.assertEqual(run_cli(['x'],json.dumps([{'invoice':V[0]['invoice']}]))[0],0)
        self.assertEqual(run_cli(['x'],json.dumps([{'invoice':''}]))[0],1)
        warning_invoice = invoice(required()+field('x',[0,1]))
        with patch('bolt11_check.checker.recover_pubkey', return_value='key'):
            code, out, _ = run_cli(['--json','x'], json.dumps([{'invoice':warning_invoice}]))
        result = json.loads(out)
        self.assertEqual(code, 0)
        self.assertTrue(result['results'][0]['matched'])
        self.assertEqual(result['results'][0]['findings'][0]['severity'], 'warning')
        self.assertEqual(result['summary']['warnings'], 1)
        code, out, _ = run_cli(['--json','--now','1496314719','x'], json.dumps([{'invoice':V[1]['invoice']}]))
        result = json.loads(out)
        self.assertEqual(code, 0)
        self.assertTrue(result['results'][0]['matched'])
        self.assertEqual(result['results'][0]['findings'][-1]['severity'], 'info')
        self.assertEqual(result['summary']['infos'], 1)
    def test_cli_missing_options_and_exit_2_errors(self):
        for args in ([],['--bad'],['--now','bad','x'],['--now','1_0','x'],['missing-file']): self.assertEqual(run_cli(args)[0],2)
        for args in (['--j', 'samples/vectors.json'], ['--n', '0', 'samples/vectors.json']):
            code,out,err=run_cli(args); self.assertEqual((code,out),(2,'')); self.assertTrue(err)
        code,out,err=run_cli(['x'], '[' * 2000 + '0' + ']' * 2000)
        self.assertEqual((code,out),(2,'')); self.assertTrue(err); self.assertNotIn('Traceback', err)
        for data in ('{','{}','[1]','[{}]','[{"invoice":1}]','[{"invoice":"x","description":1}]','[{"invoice":"x","valid":1}]','[{"invoice":"x","valid":null}]'):
            code,out,err=run_cli(['x'],data); self.assertEqual((code,out),(2,'')); self.assertTrue(err)
        for constant in ('NaN', 'Infinity', '-Infinity'):
            code,out,err=run_cli(['x'], '[{"invoice":"x","extra":' + constant + '}]')
            self.assertEqual((code,out),(2,'')); self.assertTrue(err)
        code,out,err=run_cli(['samples/vectors.json','missing-file']); self.assertEqual((code,out),(2,'')); self.assertTrue(err)
