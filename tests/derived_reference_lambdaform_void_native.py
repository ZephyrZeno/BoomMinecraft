"""Execute original void Code with controlled ASM peers, not real MH or GC."""
from pathlib import Path
import argparse
import importlib.util
import json

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


C = load('void_reference_native_composition', ROOT / 'tests/derived_lambdaform_reference_composition_native.py')
F = load('void_reference_native_contract', ROOT / 'scripts/derived-reference-lambdaform-void-source.py')


def peers(imports, slots):
    text, ids, names, inverse = C.peers(imports, slots)
    extra = ['argument3', 'argc1', 'argc2', 'mode1', 'mode2', 'caller1', 'caller2', 'return_type1', 'return_type2']
    before = '.data\n'
    after = before + ''.join(f'PUBLIC test_{n}\ntest_{n} QWORD 0\n' for n in extra)
    assert text.count(before) == 1
    text = text.replace(before, after, 1)
    edits = []
    for stage, before in [(1, ' mov QWORD PTR [test_argument1],rax\n'), (2, ' mov QWORD PTR [test_argument2],rax\n')]:
        after = before + (' mov rax,QWORD PTR [rdx+16]\n mov QWORD PTR [test_argument3],rax\n' if stage == 2 else '')
        for offset, name in [(12, 'mode'), (16, 'argc'), (20, 'return_type'), (24, 'caller')]:
            after += f' mov eax,DWORD PTR [r8+{offset}]\n mov QWORD PTR [test_{name}{stage}],rax\n'
        assert text.count(before) == 1
        text = text.replace(before, after, 1)
        edits.append(dict(before=before, after=after))
    return text, ids, names + extra, dict(parent=inverse, void_capture=edits)


def fixture(shape, bindings):
    effects = shape['result_expression']['void_effects']
    assert len(effects) == 2
    offsets = {row['constant']: row['offset'] for row in bindings}

    def expected_calls(receiver, first_input, second_input, intermediate):
        parameters = [receiver, first_input, second_input]

        def value(expression):
            if set(expression) == {'parameter'}:
                index = expression['parameter']
                assert type(index) is int and 0 <= index < len(parameters)
                return parameters[index]
            if set(expression) == {'null'}:
                assert expression['null'] is True
                return 0
            if set(expression) == {'cast', 'value'}:
                return value(expression['value'])
            if set(expression) == {'field_constant', 'receiver'}:
                base = value(expression['receiver'])
                offset = offsets[expression['field_constant']]
                assert base == receiver and 0 <= offset <= 56 and offset % 8 == 0
                return C.U64.from_address(base + offset).value
            assert expression == effects[0], 'Only the already-returned Object call can be an argument'
            return intermediate

        return [item for effect in effects for item in
                [value(effect['receiver']), *(value(argument) for argument in effect['arguments'])]]

    return F.H.project(C.run, [
    ('argv=(U64*2)(T.addressof(receiver),argument)', 'argv=(U64*3)(T.addressof(receiver),argument,data)'),
    ('for mid,final in((intermediate,result),(0,result),(intermediate,0),(argument,argument)):',
     'for passed,mid,final,extra in((argument,intermediate,result,data),(argument,0,result,data),(argument,intermediate,0,data),(argument,argument,argument,data),(0,intermediate,result,data),(argument,intermediate,result,0),(data,intermediate,result,argument),(0,0,0,0)):'),
    ('actual=call(name,ctx)\n                good', 'actual=call(name,ctx,(U64*3)(T.addressof(receiver),passed,extra))\n                good'),
    ("good(name,'two_reference_calls_'+str(len(cases)),actual==final and",
     "good(name,'two_reference_calls_'+str(len(cases)),actual==0 and"),
    ("('poly_count','receiver1','argument1','receiver2','argument2','mode','argc','return_type','caller')]==[2,first,argument,second,mid,2,1,4591,cid]",
     "('poly_count','receiver1','argument1','receiver2','argument2','argument3','mode1','argc1','return_type1','caller1','mode2','argc2','return_type2','caller2')]==[2,*expected_calls(T.addressof(receiver),passed,extra,mid),2,1,4591,cid,2,2,109944,cid]"),
    ('(U64*2)(0,argument)', '(U64*3)(0,argument,data)'),
    ("good(entry,'cold_ClassData_before_both_calls',call(entry,ctx)==result",
     "good(entry,'cold_ClassData_before_both_calls',call(entry,ctx)==0"),
    ], dict(peers=peers, expected_calls=expected_calls, __file__=__file__))


def run(args):
    ns = F.N.read(F.A.artifact(args.namespace))
    proof = F.N.read(ns['definition_source'])
    shape = proof['entry_shape']
    assert shape['parameter_count'] == 3 and shape['invoke_PCs'] == [15, 34] and shape['dropped_parameter_locals'] == []
    assert [(r['holder'], r['offset']) for r in proof['field_bindings']] == [(4876, 40), (4876, 32)]
    run_, inverse = fixture(shape, proof['field_bindings'])
    run_(args)
    path = args.output / 'verification.json'
    value = json.loads(path.read_bytes())
    value.update(void_fixture_inverse=inverse, first_Object_and_second_void_domains_checked=True,
        argument_order_discovered_from_independent_Source_expressions=True,
        ordered_reference_effects_and_second_input_checked=True, arbitrary_void_peer_RAX_ignored=True)
    value['inputs'] += [F.A.artifact(C.__file__), F.A.artifact(F.__file__), ns['definition_source']]
    for ref in value['inputs']:
        F.A.checked(ref)
    path.write_text(json.dumps(value, indent=2) + '\n', encoding='utf8')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('namespace', 'compiled', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    run(parser.parse_args())
