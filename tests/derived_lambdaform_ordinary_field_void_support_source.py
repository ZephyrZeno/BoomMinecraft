"""Negative coverage for the original ordinary-field LF support boundary."""
from pathlib import Path
import argparse
import copy
import importlib.util
import json
import types

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('test_ordinary_field_support', ROOT / 'scripts/derived-lambdaform-ordinary-field-void-support-source.py')
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)
F, A = S.F, S.F.A


def run(args):
    out = args.output.resolve()
    assert out.is_relative_to(ROOT / '.boom') and not out.exists()
    out.mkdir(parents=True)
    source_ref, carrier_ref = A.artifact(args.source), A.artifact(args.carrier)
    source, carrier = F.N.read(source_ref), F.N.read(carrier_ref)
    ns = F.N.read(source['namespace'])
    prefix = F.N.read(ns['base_prefix'])
    proof = F.N.read(source['definition_source'])
    rejected = []
    with F.C.S.base_scope(Path(prefix['base']['batch']), Path(prefix['base']['plan'])):
        sources = F.C.Sources(Path(prefix['base']['batch']), Path(prefix['base']['plan']))
        assert F.qualify(sources, ns['parent'], ns['capture']) == proof
        # Qualification is freshly computed once in this immutable test scope.
        # Negative cases exercise the remaining validator, not a global cache.
        def qualified(actual_sources, parent, capture):
            assert actual_sources is sources and parent == ns['parent'] and capture == ns['capture']
            return proof
        private = types.SimpleNamespace(**dict(F.__dict__, qualify=qualified))
        base_validate = types.FunctionType(S._base_validate.__code__, dict(S._base_validate.__globals__, F=private), S._base_validate.__name__)
        validate = types.FunctionType(S.validate.__code__, dict(S.__dict__, F=private, _base_validate=base_validate), S.validate.__name__)
        rows = validate(sources, ns, carrier, source['definition_source'])
        assert len(rows) == len(ns['slots']) and all(not row['sites'] for row in rows)

        def reject(label, mutate):
            changed = copy.deepcopy(carrier)
            mutate(changed)
            try:
                validate(sources, ns, changed, source['definition_source'])
            except ValueError:
                rejected.append(label)
                return
            raise AssertionError('Accepted ' + label)

        def binding(c, kind):
            return next(b for b in c['slots'][0]['bindings'] if b['kind'] == kind)

        reject('missing slot', lambda c: c['slots'].pop())
        reject('missing CP binding', lambda c: c['slots'][0]['bindings'].pop())
        reject('duplicate CP binding', lambda c: c['slots'][0]['bindings'].append(c['slots'][0]['bindings'][0]))
        reject('static holder changed', lambda c: binding(c, 'OriginalStaticField').update(holder=4591))
        reject('static field ID changed', lambda c: binding(c, 'OriginalStaticField').update(field_id=1))
        reject('static source pointer changed', lambda c: binding(c, 'OriginalStaticField').update(metadata_pointer='/rows/100'))
        reject('virtual declaration changed', lambda c: binding(c, 'NormalVirtual').update(declaration_uid=113186))
        reject('virtual receiver holder changed', lambda c: binding(c, 'NormalVirtual').update(holder=4591))
        reject('virtual dispatcher label changed', lambda c: binding(c, 'NormalVirtual').update(label='boom_m113187'))
        reject('static Code changed', lambda c: binding(c, 'NormalStatic').update(code_sha256='0' * 64))
        reject('original entry Code changed', lambda c: c['slots'][0]['methods'][0].update(code_sha256='0' * 64))
        reject('original initializer Code changed', lambda c: c['slots'][0]['methods'][1].update(code_sha256='0' * 64))
        reject('original PC missing', lambda c: c['slots'][0]['methods'][0]['original_PC_sequence'].pop())
        reject('long local misclassified as root', lambda c: c['slots'][0]['methods'][0]['reference_maps'][8]['local_slots'].append(3))
        reject('long operand misclassified as root', lambda c: next(r for r in c['slots'][0]['methods'][0]['reference_maps'] if r['pc'] == 33)['operand_values'].append(2))
        reject('fake reference return root', lambda c: c['slots'][0]['methods'][0]['reference_maps'][-1]['operand_values'].append(0))
        reject('fake polymorphic site', lambda c: c['slots'][0]['call_sites'].append(dict(constant=32)))
        reject('unqualified array identity', lambda c: c['slots'][0]['retained_arrays'].append(dict(runtime_type_id=1)))
        for ordinal, (label, mutate) in enumerate([
            ('native relabeled Java body', lambda r: r.update(Java_body_provided=True)),
            ('incomplete receiver domain', lambda r: r['projection']['rows'].clear()),
            ('final holder domain pruned', lambda r: r['projection']['all_nominal_descendants'].append(4591)),
            ('abstract declaration direct call', lambda r: r.update(abstract_declaration_called_directly=True)),
            ('different template', lambda r: r.update(template_key='foreign-template')),
        ]):
            current = binding(carrier, 'NormalVirtual')
            bad = F.N.read(current['source_proof'])
            mutate(bad)
            file = out / f'invalid-virtual-{ordinal}.json'
            file.write_text(json.dumps(bad), encoding='utf8')
            ref = A.artifact(file)
            reject(label, lambda c, ref=ref: binding(c, 'NormalVirtual').update(source_proof=ref))
    inputs = [source_ref, carrier_ref, source['definition_source'], source['namespace'], A.artifact(__file__), A.artifact(S.__file__), *proof['inputs']]
    for ref in inputs:
        A.checked(ref)
    file = out / 'verification.json'
    file.write_text(json.dumps(dict(verified=True, source=source_ref, carrier=carrier_ref, definitions=len(rows), rejected=rejected,
        complete_original_support_validated=True, fresh_qualification_shared_only_inside_immutable_test_scope=True,
        inputs=inputs, inputs_before_after_equal=True, Native_or_JVM_executed=False, full_game_ready=False), indent=2) + '\n', encoding='utf8')
    print(json.dumps(dict(verified=True, rejections=len(rejected), proof=A.artifact(file))), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'carrier', 'output'):
        parser.add_argument('--' + name, required=True, type=Path)
    run(parser.parse_args())
