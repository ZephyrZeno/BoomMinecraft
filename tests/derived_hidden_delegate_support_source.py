"""Actual typed delegate support and complete ordinary virtual binding checks."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]


def artifact(path):
    path = Path(path).resolve(strict=True)
    with path.open('rb') as stream:
        sha = hashlib.file_digest(stream, 'sha256').hexdigest()
    return dict(path=str(path), digest=dict(size=path.stat().st_size, sha256=sha))


def run(args):
    spec = importlib.util.spec_from_file_location('tested_delegate_support', args.api)
    api = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(api)
    namespace = json.loads(args.namespace.read_bytes())
    model = json.loads(args.compiler_model.read_bytes())
    audit = json.loads(args.dispatch_verification.read_bytes())
    if audit['verified'] is not True:
        raise ValueError('Actual parent virtual table/thunk/target proof is required')
    output = api.definition_assembly_mh_delegate(namespace, model, args.epoch, args.token, args.root_symbol)
    results = []
    for slot in model['slots']:
        typ = slot['definition']['runtime_type_id']
        virtual = slot['ordinary_virtual_calls'][0]
        site = slot['call_sites'][0]
        if not (virtual['label'] == 'boom_batch_call_4897_22_182' and
                virtual['declaration_uid'] == 45670 and virtual['abstract_declaration_called_directly'] is False and
                virtual['all_concrete_target_entry_and_body_sources_provided'] is True):
            raise ValueError('Actual complete getTarget source binding is required')
        if site['user_parameter_type_ids'] != [4591, 109940, 4591] or site['raw_argument_count'] != 4:
            raise ValueError('Typed delegate must retain its three users and original MH receiver')
        expected = f"boom_derived_sigpoly_site_{typ}_{site['constant']} DWORD 04953484Dh,1,64,2\n DWORD 3,109944,{typ},{site['constant']}\n"
        if expected not in output:
            raise ValueError('Complete mode2/Void Site declaration differs')
        if 'call boom_m45670' in output:
            raise ValueError('Abstract getTarget must never be directly called')
        results.append(dict(case='typed_delegate_and_complete_virtual_' + str(typ), verified=True))

    def rejected(name, mutate):
        clone = copy.deepcopy(model)
        mutate(clone['slots'][0])
        try:
            api.definition_assembly_mh_delegate(namespace, clone, args.epoch, args.token, args.root_symbol)
        except (ValueError, KeyError):
            results.append(dict(case=name, verified=True, rejected=True))
            return
        raise ValueError('Invalid delegate source accepted: ' + name)

    rejected('missing_virtual_source', lambda slot: slot.update(ordinary_virtual_calls=[]))
    rejected('incomplete_virtual_table', lambda slot: slot['ordinary_virtual_calls'][0].update(complete_ordinary_virtual_dispatch=False))
    rejected('missing_concrete_target', lambda slot: slot['ordinary_virtual_calls'][0].update(all_concrete_target_entry_and_body_sources_provided=False))
    rejected('abstract_direct_call', lambda slot: slot['ordinary_virtual_calls'][0].update(abstract_declaration_called_directly=True))
    rejected('erased_int', lambda slot: slot['call_sites'][0]['user_parameter_type_ids'].__setitem__(1, 4591))
    rejected('wrong_mode', lambda slot: slot['call_sites'][0].update(mode=3))
    rejected('lost_implicit_MH_receiver', lambda slot: slot['call_sites'][0].update(raw_argument_count=3))
    rejected('void_as_reference', lambda slot: slot['call_sites'][0].update(return_type_id=4591))
    rejected('static_frontend_substitution', lambda slot: slot['call_sites'][0].update(entry_point='boom_mhn_link_static_external'))
    return output, results


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--api', type=Path, default=ROOT / 'scripts/derived-hidden-support-source.py')
    for name in ('namespace', 'compiler-model', 'dispatch-verification', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--epoch', type=int, required=True)
    parser.add_argument('--token', type=int, required=True)
    parser.add_argument('--root-symbol', required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    inputs = [artifact(p) for p in (__file__, args.api, args.namespace, args.compiler_model, args.dispatch_verification)]
    text, cases = run(args)
    if any(artifact(ref['path']) != ref for ref in inputs):
        raise ValueError('Direct source inputs changed during checks')
    (args.output / 'definition-data.asm').write_text(text, encoding='utf8', newline='\n')
    proof = dict(verified=True, cases=cases, case_count=len(cases), inputs=inputs,
                 assembly=artifact(args.output / 'definition-data.asm'), inputs_before_after_equal=True,
                 ordinary_virtual_parent_verification=artifact(args.dispatch_verification),
                 ML64_or_native_or_Guest=False)
    (args.output / 'verification.json').write_text(json.dumps(proof, indent=2) + '\n', encoding='utf8', newline='\n')
    print(json.dumps(artifact(args.output / 'verification.json')), flush=True)
