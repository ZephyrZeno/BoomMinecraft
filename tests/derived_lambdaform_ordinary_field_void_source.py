"""Replay original ordinary-field LF Code, category-2 locals and source domains."""
from pathlib import Path
import argparse
import copy
import importlib.util
import json

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('test_ordinary_field_source', ROOT / 'scripts/derived-lambdaform-ordinary-field-void-source.py')
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)
A = F.A


def run(args):
    out = args.output.resolve()
    assert out.is_relative_to(ROOT / '.boom') and not out.exists()
    out.mkdir(parents=True)
    source_ref = A.artifact(args.source)
    source = F.N.read(source_ref)
    proof = F.N.read(source['definition_source'])
    namespace = F.N.read(source['namespace'])
    capture = F.N.read(source['capture'])
    blob = A.checked(capture['classfile']).read_bytes()
    raw = F.C.I.Source(blob)
    shape = F.entry_shape(raw)
    assert shape == proof['entry_shape']
    assert len(shape['program']) == 19 and len(shape['calls']) == 4 and len(shape['static_fields']) == 1
    assert shape['category2_locals_are_not_roots']
    maps = {r['pc']: r for r in shape['expected_reference_maps']}
    assert maps[33]['operand_values'] == [0, 1, 3] and maps[33]['local_slots'] == [0, 1, 2, 5, 6, 7]
    assert all(not {3, 4}.intersection(r['local_slots']) for r in maps.values())
    assert maps[36]['operand_values'] == [] and shape['result_expression'] == dict(void=True)
    assert F.descriptor_types('(Ljava/lang/Object;J)Ljava/lang/Object;') == (['Ljava/lang/Object;', 'J'], 'Ljava/lang/Object;')
    rejected = []

    def reject(label, call):
        try:
            call()
        except (ValueError, IndexError):
            rejected.append(label)
            return
        raise AssertionError('Accepted ' + label)

    code = raw.code(raw.methods[0])['bytes']
    assert blob.count(code) == 1
    start = blob.index(code)

    def changed(pc, value):
        return F.C.I.Source(blob[:start + pc] + bytes(value) + blob[start + pc + len(value):])

    for label, pc, value in [
        ('long stored as reference', 4, [78]),
        ('reference load from long local', 30, [45]),
        ('long high-half read', 30, [22, 4]),
        ('reference read from uninitialized local', 9, [58, 7]),
        ('ordinary call changed to static', 33, [184]),
        ('static changed to virtual', 1, [182]),
        ('wrong field CP tag', 12, [0, 30]),
        ('wrong method CP tag', 34, [0, 26]),
        ('untyped native receiver', 25, [0, 0, 0]),
        ('reference return instead of void', 36, [176]),
        ('primitive return instead of void', 36, [173]),
        ('separate branch domain', 0, [167, 0, 3]),
    ]:
        reject(label, lambda pc=pc, value=value: F.entry_shape(changed(pc, value)))
    legal = F.entry_shape(changed(5, [42]))
    assert legal['program'] != shape['program'] and legal['result_expression'] == dict(void=True)
    assert legal['program'][3]['pc'] == shape['program'][3]['pc']

    class CodeProxy:
        def __init__(self, patch):
            self.patch = patch

        def __getattr__(self, key):
            return getattr(raw, key)

        def code(self, method):
            row = copy.deepcopy(raw.code(method))
            if method is raw.methods[0]:
                row.update(self.patch)
            return row

    for label, patch in [('category2 stack width', dict(max_stack=4)), ('long local width', dict(max_locals=7)),
                         ('handler needs CFG qualification', dict(handlers=[dict(start=0, end=1, target=1, catch_type=None)]))]:
        reject(label, lambda patch=patch: F.entry_shape(CodeProxy(patch)))
    for descriptor in ['(I)Ljava/lang/Object;', '([Ljava/lang/Object;)V', '()I', '(D)J', '(J)Vtrailing']:
        reject('separate descriptor ' + descriptor, lambda descriptor=descriptor: F.descriptor_types(descriptor))

    reject('Object-result scope does not accept void', lambda: F.BASE.entry_shape(raw))
    getter = ROOT / '.boom/field-lambdaform-integration-v882-a/hidden-request-a/observation/definition.class'
    assert getter.read_bytes() == blob
    prefix = F.N.read(namespace['base_prefix'])
    with F.C.S.base_scope(Path(prefix['base']['batch']), Path(prefix['base']['plan'])):
        sources = F.C.Sources(Path(prefix['base']['batch']), Path(prefix['base']['plan']))
        assert F.qualify(sources, source['actual_parent'], source['capture']) == proof
        for ordinal, (label, mutate) in enumerate([
            ('wrong definition flags', lambda r: r.update(definition_flags=7)),
            ('skipped initialization', lambda r: r.update(initialize=0)),
            ('nonzero interval offset', lambda r: r.update(offset=1)),
            ('truncated Classfile', lambda r: r.update(length=r['length'] - 1)),
            ('wrong lookup Class', lambda r: r['lookup_class'].update(represented_type_id=4591)),
            ('foreign lookup loader', lambda r: r['lookup_class'].update(loader_index=1)),
            ('foreign lookup module', lambda r: r['lookup_class'].update(module_index=1)),
            ('missing ClassData', lambda r: r['class_data'].update(oop=0)),
            ('wrong ClassData type', lambda r: r['class_data'].update(type_id=4591)),
            ('foreign protection domain', lambda r: r['protection_domain'].update(oop=16)),
        ]):
            bad = copy.deepcopy(capture)
            mutate(bad)
            file = out / f'invalid-{ordinal}.json'
            file.write_text(json.dumps(bad), encoding='utf8')
            ref = A.artifact(file)
            reject(label, lambda ref=ref: F.qualify(sources, source['actual_parent'], ref))
        assert F.reserve(sources, source['actual_parent'], namespace['old_namespace'], source['capture'],
                         source['definition_source'], source['metadata_view'], capacity=len(namespace['slots'])) == namespace
    old = F.N.read(namespace['old_namespace'])
    assert namespace['all_named_additions'] == old['all_named_additions']
    assert namespace['all_slots'][:-len(namespace['slots'])] == old['all_slots']
    assert namespace['all_normal_additions'] == old['all_normal_additions']
    pins = [source_ref, source['definition_source'], source['namespace'], source['capture'], capture['classfile'],
            *proof['inputs'], A.artifact(__file__), A.artifact(F.__file__)]
    for ref in pins:
        A.checked(ref)
    file = out / 'verification.json'
    file.write_text(json.dumps(dict(verified=True, source=source_ref, complete_original_dataflow_replayed=True,
        category2_JVM_slots_checked_independently=True, long_locals_and_operands_not_roots=True,
        complete_mixed_namespace_replayed=True, legal_parameter_rewrite_discovered=True, rejected=rejected,
        inputs=pins, inputs_before_after_equal=True, Native_or_JVM_executed=False, full_game_ready=False), indent=2) + '\n', encoding='utf8')
    print(json.dumps(dict(verified=True, rejections=len(rejected), proof=A.artifact(file))), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    run(parser.parse_args())
