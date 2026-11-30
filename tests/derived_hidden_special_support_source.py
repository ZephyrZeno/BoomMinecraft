"""Locked real DMH Special support replay; no assembly or native execution."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import struct
import sys
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def artifact(path):
    path = Path(path).resolve(strict=True)
    with path.open('rb') as stream:
        sha = hashlib.file_digest(stream, 'sha256').hexdigest()
    return dict(path=str(path), digest=dict(size=path.stat().st_size, sha256=sha))


def run(args):
    api = load('tested_hidden_special_support', args.api)
    key_api = load('tested_hidden_special_key', args.key_api)
    sig_api = load('tested_original_sigpoly_wrapper', args.sigpoly_api)
    namespace = json.loads(args.namespace.read_bytes())
    model = json.loads(args.compiler_model.read_bytes())
    keys = json.loads(args.source_keys.read_bytes())
    by_type = {key['caller']['id']: key for key in keys}
    output = api.definition_assembly_dmh_special(namespace, model, args.epoch, args.token, args.root_symbol)
    if 'boom_derived_sigpoly_site_' in output or 'boom_mhn_invoke_exact_pool' in output:
        raise ValueError('Special source must not introduce a Site64 or frontend Pool')
    results = []
    for slot in model['slots']:
        typ = slot['definition']['runtime_type_id']
        for site in slot['call_sites']:
            original = by_type[typ]
            if site['key_model'] != original:
                raise ValueError('Embedded key is not the independently projected source model')
            key = re.escape(site['key_symbol'])
            match = re.search(r'^' + key + r' LABEL BYTE\n((?: BYTE [0-9,]+\n)+)', output, re.M)
            if match is None:
                raise ValueError('Complete readonly key bytes missing')
            raw = bytes(int(value) for line in match[1].splitlines()
                        for value in line.strip().removeprefix('BYTE ').split(','))
            if raw != key_api.validate_model(original):
                raise ValueError('Readonly key differs from independent canonical signature source')
            expected, imports = key_api.wrapper_assembly(original, sigpoly_api=sig_api)
            pattern = re.escape(site['label']) + r' PROC FRAME\n.*?' + re.escape(site['label']) + r' ENDP\n'
            a, b = re.search(pattern, output, re.S), re.search(pattern, expected, re.S)
            if a is None or b is None or a[0] != b[0]:
                raise ValueError('Wrapper body differs from the original signature bridge wrapper')
            results.append(dict(case='full_key_and_original_wrapper_' + str(typ), verified=True))

    def rejected(name, mutate):
        clone = copy.deepcopy(model)
        mutate(clone['slots'][0]['call_sites'][0], clone['slots'][0])
        try:
            api.definition_assembly_dmh_special(namespace, clone, args.epoch, args.token, args.root_symbol)
        except (ValueError, KeyError):
            results.append(dict(case=name, verified=True, rejected=True))
            return
        raise ValueError('Invalid Special source accepted: ' + name)

    rejected('mode3_is_not_a_Special_key', lambda site, slot: site.update(mode=3))
    rejected('wrong_signature_kind', lambda site, slot: site.update(signature_kind=2))
    rejected('wrong_provider', lambda site, slot: site.update(entry_point='boom_mhn_link_static_external'))
    def wrong_user_type(site, slot):
        values = site['user_parameter_type_ids']
        index = next((i for i, value in enumerate(values) if value == 109940), 0)
        values[index] = 4591 if values[index] == 109940 else 109940
    rejected('exact_user_type_vector_mismatch', wrong_user_type)
    rejected('wrong_real_receiver', lambda site, slot: site['raw_parameter_type_ids'].__setitem__(0, 109940))
    rejected('mutated_complete_key', lambda site, slot: site['key_model'].update(
        canonical_BSGN_hex=site['key_model']['canonical_BSGN_hex'][:-2] + 'ff'))
    rejected('implicit_MH_receiver', lambda site, slot: site['key_model'].update(implicit_MethodHandle_receiver=True))
    rejected('copied_type_capacity', lambda site, slot: site['key_model'].update(type_capacity=namespace['type_capacity'] - 8))

    def different_epoch(site, slot):
        key = site['key_model']
        key['source_epoch'] ^= 1
        raw = bytearray.fromhex(key['canonical_BSGN_hex'])
        struct.pack_into('<Q', raw, 32, key['source_epoch'])
        key['canonical_BSGN_hex'] = raw.hex()
        key['canonical_BSGN_SHA256'] = hashlib.sha256(raw).hexdigest()
    rejected('self_consistent_key_from_other_epoch', different_epoch)
    if model['slots'][0]['call_sites'][0]['return_type_id'] == 109940:
        rejected('I_result_cannot_be_Void', lambda site, slot: site.update(return_type_id=109944))
        rejected('I_result_cannot_be_narrow_Z', lambda site, slot: site.update(
            invocation_descriptor=site['invocation_descriptor'][:-1] + 'Z'))
    return output, results


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--api', type=Path, default=ROOT / 'scripts/derived-hidden-support-source.py')
    parser.add_argument('--key-api', type=Path, default=ROOT / 'scripts/method-handle-link-special-source.py')
    parser.add_argument('--sigpoly-api', type=Path, default=ROOT / 'scripts/method-handle-sigpoly-call-source.py')
    for name in ('namespace', 'compiler-model', 'source-keys', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--epoch', type=int, required=True)
    parser.add_argument('--token', type=int, required=True)
    parser.add_argument('--root-symbol', required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    inputs = [artifact(p) for p in (__file__, args.api, args.key_api, args.sigpoly_api,
                                  args.namespace, args.compiler_model, args.source_keys)]
    text, cases = run(args)
    if any(artifact(ref['path']) != ref for ref in inputs):
        raise ValueError('Direct source inputs changed during replay')
    (args.output / 'definition-data.asm').write_text(text, encoding='utf8', newline='\n')
    proof = dict(verified=True, cases=cases, case_count=len(cases), inputs=inputs,
                 complete_keys_and_original_wrapper_bodies_equal=True,
                 assembly=artifact(args.output / 'definition-data.asm'),
                 inputs_before_after_equal=True, ML64_or_native_or_VM=False)
    (args.output / 'verification.json').write_text(json.dumps(proof, indent=2) + '\n', encoding='utf8', newline='\n')
    print(json.dumps(artifact(args.output / 'verification.json')), flush=True)
