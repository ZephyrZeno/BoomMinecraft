"""Replay complete void support and reject per-CP/caller/result corruption."""
from pathlib import Path
import argparse
import importlib.util
import json
import types

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


S = load('void_reference_support_contract', ROOT / 'scripts/derived-reference-lambdaform-void-support-source.py')
T = load('void_reference_support_existing_tests', ROOT / 'tests/derived_lambdaform_reference_projection_support_source.py')
F = S.F


def run(args):
    ns = F.N.read(F.A.artifact(args.namespace))
    proof = F.N.read(ns['definition_source'])
    prefix = F.N.read(ns['base_prefix'])
    with F.C.S.base_scope(Path(prefix['base']['batch']), Path(prefix['base']['plan'])):
        sources = F.C.Sources(Path(prefix['base']['batch']), Path(prefix['base']['plan']))
        assert F.qualify(sources, ns['parent'], ns['capture']) == proof

        def qualified(actual_sources, parent, capture):
            assert actual_sources.summary == sources.summary and parent == ns['parent'] and capture == ns['capture']
            return proof

        private_f = types.SimpleNamespace(**dict(F.__dict__, qualify=qualified))
        base = types.FunctionType(S._base_validate.__code__, dict(S._base_validate.__globals__, F=private_f), S._base_validate.__name__)
        validate = types.FunctionType(S.validate.__code__, dict(S.__dict__, F=private_f, _base_validate=base), S.validate.__name__)
        private_s = types.SimpleNamespace(**dict(S.__dict__, validate=validate))
        shape = proof['entry_shape']
        maps = {r['pc']: r for r in shape['expected_reference_maps']}
        pc = shape['invoke_PCs'][0]
        second_cp = shape['invoke_sites'][1]['constant']
        extra = """('second signature domain erased',lambda s:s['call_sites'].pop()),
            ('second domain CP aliased',lambda s:s['call_sites'][1].update(constant=22)),
            ('void descriptor collapsed',lambda s:s['call_sites'][1].update(invocation_descriptor=s['call_sites'][0]['invocation_descriptor'])),
            ('void result relabeled Object',lambda s:s['call_sites'][1].update(return_type_id=4591)),
            ('void raw vector collapsed',lambda s:s['call_sites'][1].update(raw_argument_count=2)),
            ('void value argument erased',lambda s:s['call_sites'][1].update(user_parameter_type_ids=[4591])),
            ('second caller aliased',lambda s:s['call_sites'][1].update(caller_type_id=4591)),
            ('second call label aliased',lambda s:s['call_sites'][1].update(label=s['call_sites'][0]['label'])),
            ('second original PC erased',lambda s:s['call_sites'][1]['occurrences'].clear()),
            ('second CP binding lost',lambda s:s['bindings'].pop(next(i for i,b in enumerate(s['bindings'])if b['kind']=='SignaturePolymorphic'and b['constant']==SECOND_CP))),
            ('repeated CP occurrence erased',lambda s:s['call_sites'][0]['occurrences'].pop()),
            ('invokeBasic mode changed',lambda s:s['call_sites'][0].update(mode=1))""".replace('SECOND_CP', str(second_cp))
        run_, inverse = F.H.project(T.run, [
            ("text.count('    call '+slot['call_sites'][0]['label']+'\\n')==1", "all(text.count('    call '+site['label']+'\\n')==len(site['occurrences'])for site in slot['call_sites'])"),
            ('map_(s,0).update(local_slots=[0,2])', 'map_(s,0).update(local_slots=' + repr(maps[0]['local_slots'][:-1]) + ')'),
            ('map_(s,13).update(local_slots=[0,1,2])', f'map_(s,{pc}).update(local_slots=' + repr(maps[pc]['local_slots'][:-1]) + ')'),
            ('map_(s,13).update(operand_values=[0])', f'map_(s,{pc}).update(operand_values=[0])'),
            ('map_(s,16).update(operand_values=[])', f'map_(s,{shape["return_PC"]}).update(operand_values=[0])'),
            ("s['call_sites'][0]['occurrences'][0].update(PC=12)", f"s['call_sites'][0]['occurrences'][0].update(PC={pc+1})"),
            ("('invokeBasic mode changed',lambda s:s['call_sites'][0].update(mode=1))", extra),
            ('one_original_call_retained=True', 'all_original_Object_void_calls_retained=True'),
        ], dict(S=private_s, F=F, __file__=__file__))
    run_(args)
    path = args.output / 'verification.json'
    value = json.loads(path.read_bytes())
    value.update(void_support_suite_inverse=inverse, immutable_test_scope_qualification_shared=True)
    value['inputs'].append(F.A.artifact(T.__file__))
    for ref in value['inputs']:
        F.A.checked(ref)
    path.write_text(json.dumps(value, indent=2) + '\n', encoding='utf8')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('namespace', 'compiler-slots', 'support-source', 'code-source', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    run(parser.parse_args())
