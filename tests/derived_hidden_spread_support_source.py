"""Pure source checks for captured spread Code and retained original arrays."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]


def artifact(path):
    path = Path(path).resolve(strict=True)
    with path.open('rb') as stream:
        sha = hashlib.file_digest(stream, 'sha256').hexdigest()
    return dict(path=str(path), digest=dict(size=path.stat().st_size, sha256=sha))


def run(args):
    spec = importlib.util.spec_from_file_location('tested_spread_support', args.api)
    api = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(api)
    namespace = json.loads(args.namespace.read_bytes())
    model = json.loads(args.compiler_model.read_bytes())
    proof = json.loads(args.array_source.read_bytes())
    if proof['verified'] is not True or proof['source_epoch'] != model['source_epoch']:
        raise ValueError('An original array source proof for this epoch is required')
    output = api.definition_assembly_mh_spread(namespace, model, args.epoch, args.token, args.root_symbol)
    results = []
    for slot in model['slots']:
        typ = slot['definition']['runtime_type_id']
        array, = slot['retained_arrays']
        if array['source_proof'] != artifact(args.array_source):
            raise ValueError('Retained array proof was substituted')
        source = proof
        for key in array['metadata_pointer'].split('/')[1:]:
            source = source[int(key)] if isinstance(source, list) else source[key]
        if not (all(source[key] == array[key] for key in
                    ('descriptor', 'runtime_type_id', 'component_type_id')) and
                source['kind'] == 2 and source['shift'] == 3 and source['dimensions'] == 1 and
                source['reference_array'] is True and source['ordinary_LOUT'] is None):
            raise ValueError('Original retained array row differs')
        call, = slot['ordinary_static_calls']
        if call['method_uid'] != 46816 or call['source_opcode'] != 184:
            raise ValueError('The original spread check must remain an ordinary static call')
        for site in slot['call_sites']:
            expected = f"boom_derived_sigpoly_site_{typ}_{site['constant']} DWORD 04953484Dh,1,64,2\n DWORD {site['user_argument_count']},4591,{typ},{site['constant']}\n"
            if expected not in output or site['raw_argument_count'] != site['user_argument_count'] + 1:
                raise ValueError('Original reference invokeBasic mode2 or receiver differs')
        if f'boom_layout{array["runtime_type_id"]} ' in output:
            raise ValueError('A retained array must not acquire an ordinary fixed layout')
        results.append(dict(case='original_spread_source_' + str(typ), verified=True))

    def rejected(name, mutate):
        clone = copy.deepcopy(model)
        mutate(clone['slots'][0])
        try:
            api.definition_assembly_mh_spread(namespace, clone, args.epoch, args.token, args.root_symbol)
        except (ValueError, KeyError):
            results.append(dict(case=name, verified=True, rejected=True))
            return
        raise ValueError('Invalid spread source accepted: ' + name)

    rejected('missing_retained_array', lambda s: s.update(retained_arrays=[]))
    rejected('primitive_array_substitution', lambda s: s['retained_arrays'][0].update(descriptor='[I'))
    rejected('component_substitution', lambda s: s['retained_arrays'][0].update(component_type_id=4941))
    rejected('fresh_array_identity', lambda s: s['retained_arrays'][0].update(runtime_type_id=namespace['old_type_capacity']))
    rejected('missing_array_row_pointer', lambda s: s['retained_arrays'][0].update(metadata_pointer='boom_t58257'))
    rejected('invalid_array_source_hash', lambda s: s['retained_arrays'][0]['source_proof']['digest'].update(sha256=''))
    rejected('missing_spread_call', lambda s: s.update(ordinary_static_calls=[]))
    rejected('wrong_check_descriptor', lambda s: s['ordinary_static_calls'][0].update(invocation_descriptor='(Ljava/lang/Object;)V'))
    rejected('check_from_wrong_original_pc', lambda s: s['ordinary_static_calls'][0]['occurrences'][0].update(PC=65535))
    rejected('check_as_invokevirtual', lambda s: s['ordinary_static_calls'][0].update(source_opcode=182))
    rejected('wrong_check_uid', lambda s: s['ordinary_static_calls'][0].update(method_uid=46746))
    rejected('missing_polymorphic_site', lambda s: s['call_sites'].pop())
    rejected('lost_MH_receiver', lambda s: s['call_sites'][0].update(raw_argument_count=s['call_sites'][0]['user_argument_count']))
    rejected('changed_return_type', lambda s: s['call_sites'][0].update(return_type_id=109940))
    try:
        api.definition_assembly(namespace, model, args.epoch, args.token, args.root_symbol)
    except ValueError:
        results.append(dict(case='legacy_MH_profile_remains_closed', verified=True, rejected=True))
    else:
        raise ValueError('The legacy MH profile accepted the extra ordinary spread call')
    return output, results


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--api', type=Path, default=ROOT / 'scripts/derived-hidden-support-source.py')
    for name in ('namespace', 'compiler-model', 'array-source', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--epoch', type=int, required=True)
    parser.add_argument('--token', type=int, required=True)
    parser.add_argument('--root-symbol', required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    inputs = [artifact(p) for p in (__file__, args.api, args.namespace, args.compiler_model, args.array_source)]
    text, cases = run(args)
    if any(artifact(ref['path']) != ref for ref in inputs):
        raise ValueError('Direct source inputs changed during checks')
    (args.output / 'definition-data.asm').write_text(text, encoding='utf8', newline='\n')
    proof = dict(verified=True, cases=cases, case_count=len(cases), inputs=inputs,
                 assembly=artifact(args.output / 'definition-data.asm'), inputs_before_after_equal=True,
                 array_source=artifact(args.array_source),
                 scope='Original Object[] branch source; other helper branches are not execution admission',
                 ML64_or_native_or_Guest=False)
    (args.output / 'verification.json').write_text(json.dumps(proof, indent=2) + '\n', encoding='utf8', newline='\n')
    print(json.dumps(artifact(args.output / 'verification.json')), flush=True)
