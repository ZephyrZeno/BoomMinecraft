"""Replay int support/Context producers and reject corrupted per-CP contracts."""
from pathlib import Path
import argparse
import copy
import importlib.util
import json
import types

ROOT = Path(__file__).resolve().parents[1]


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


S = load('int_support_test_contract', 'derived-reference-lambdaform-int-support-source.py')
X = load('int_support_test_Context', 'derived-lambdaform-reference-composition-context-source.py')
F = S.F


def run(args):
    refs = {key: F.A.artifact(getattr(args, key)) for key in ['namespace', 'compiler_slots', 'support_source', 'code_source']}
    ns, carrier, support, code = [F.N.read(refs[key]) for key in ['namespace', 'compiler_slots', 'support_source', 'code_source']]
    assert carrier['namespace'] == support['namespace'] == code['namespace'] == refs['namespace']
    prefix = F.N.read(ns['base_prefix'])
    proof = F.N.read(ns['definition_source'])
    with F.C.S.base_scope(Path(prefix['base']['batch']), Path(prefix['base']['plan'])):
        sources = F.C.Sources(Path(prefix['base']['batch']), Path(prefix['base']['plan']))
        result = S.assembly(sources, ns, carrier, ns['definition_source'], support['source_epoch'],
                            support['namespace_token'], support['root_span']['symbol'])
        assert result.pop('assembly').encode() == F.A.checked(support['assembly']).read_bytes()
        assert all(result[key] == support[key] for key in result)

        def qualified(actual_sources, parent, capture):
            assert actual_sources is sources and parent == ns['parent'] and capture == ns['capture']
            return proof

        # Reuse the qualification already independently replayed above for
        # carrier mutation fixtures only. The production validator is untouched.
        private_f = types.SimpleNamespace(**dict(F.__dict__, qualify=qualified))
        validate = types.FunctionType(S._base_validate.__code__, dict(S._base_validate.__globals__, F=private_f), S._base_validate.__name__)
        rejected = []

        def reject(label, mutate):
            bad = copy.deepcopy(carrier)
            mutate(bad['slots'][0])
            try:
                validate(sources, ns, bad, ns['definition_source'])
            except ValueError:
                rejected.append(label)
                return
            raise AssertionError('Accepted invalid carrier: ' + label)

        def field(slot):
            return next(row for row in slot['bindings'] if row['kind'] == 'InstanceField')

        def map_at(slot, pc):
            return next(row for row in slot['methods'][0]['reference_maps'] if row['pc'] == pc)

        call_pc, return_pc = proof['entry_shape']['invoke_PCs'][0], proof['entry_shape']['return_PC']
        final_index = next(i for i, row in enumerate(carrier['slots'][0]['call_sites']) if row['invocation_descriptor'].endswith(')I'))
        for label, mutate in [
            ('field offset changed', lambda slot: field(slot).update(offset=0)),
            ('field width changed', lambda slot: field(slot).update(storage_bytes=4)),
            ('field identity changed', lambda slot: field(slot).update(field_id=1)),
            ('field row changed', lambda slot: field(slot).update(metadata_pointer='/rows/999')),
            ('int return made Object', lambda slot: slot['call_sites'][final_index].update(return_type_id=4591)),
            ('int return made void', lambda slot: slot['call_sites'][final_index].update(return_type_id=109944)),
            ('int return made boolean', lambda slot: slot['call_sites'][final_index].update(return_type_id=109936)),
            ('signature domain erased', lambda slot: slot['call_sites'].pop()),
            ('signature CP aliased', lambda slot: slot['call_sites'][final_index].update(constant=slot['call_sites'][0]['constant'])),
            ('signature descriptor collapsed', lambda slot: slot['call_sites'][final_index].update(invocation_descriptor='(Ljava/lang/Object;)Ljava/lang/Object;')),
            ('int result marked GC reference', lambda slot: map_at(slot, return_pc).update(operand_values=[0])),
            ('reference call operand root erased', lambda slot: map_at(slot, call_pc).update(operand_values=[])),
            ('entry Object local root erased', lambda slot: map_at(slot, 0).update(local_slots=[])),
            ('invokeBasic mode changed', lambda slot: slot['call_sites'][0].update(mode=1)),
            ('implicit receiver erased', lambda slot: slot['call_sites'][0].update(raw_argument_count=1)),
            ('caller identity changed', lambda slot: slot['call_sites'][0].update(caller_type_id=4591)),
            ('original invoke PC erased', lambda slot: slot['call_sites'][0]['occurrences'].clear()),
            ('initializer Code changed', lambda slot: slot['methods'][1].update(code_sha256='0' * 64)),
            ('original instruction erased', lambda slot: slot['methods'][0]['original_PC_sequence'].pop()),
        ]:
            reject(label, mutate)
    parts = []
    for slot in carrier['slots']:
        text, inverse = X.project(F.A.checked(slot['assembly']).read_text('utf8'), slot)
        assert inverse['complete_original_Source_inverse'] and not inverse['new_external_helpers']
        assert all(text.count('    call ' + site['label'] + '\n') == len(site['occurrences']) for site in slot['call_sites'])
        parts.append(text)
    assert F.A.checked(code['assembly']).read_text('utf8').split('.code\n', 1)[1] == '\n'.join(parts) + '\nEND\n'
    inputs = [*refs.values(), ns['definition_source'], support['assembly'], code['assembly'],
              *[slot['assembly'] for slot in carrier['slots']], *[F.A.artifact(m.__file__) for m in (S, X)], F.A.artifact(__file__)]
    for ref in inputs:
        F.A.checked(ref)
    out = args.output.resolve()
    assert out.is_relative_to(ROOT / '.boom') and not out.exists()
    out.mkdir(parents=True)
    target = out / 'verification.json'
    target.write_text(json.dumps(dict(verified=True, rejected=rejected, whole_support_and_Context_producers_replayed=True,
        exact_int_and_intermediate_Object_domains_checked=True, all_original_calls_preserved=True,
        inputs=inputs, inputs_before_after_equal=True, Native_executed=False, full_game_ready=False), indent=2) + '\n', encoding='utf8')
    print(json.dumps(dict(verified=True, rejected=len(rejected), receipt=F.A.artifact(target))), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('namespace', 'compiler-slots', 'support-source', 'code-source', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    run(parser.parse_args())
