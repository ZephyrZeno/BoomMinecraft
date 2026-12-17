"""Execute original long MH assembly against controlled assembly services.

The test replay is an oracle only. It is never installed in the game runtime;
the peers do not provide original MethodHandles, managed heap or GC behavior.
"""
from pathlib import Path
import argparse
import importlib.util
import json
import os
import types

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BASE = load('long_native_services', ROOT/'tests/derived_reference_lambdaform_void_native.py')
TYPED = load('long_native_type_capture', ROOT/'tests/derived_lambdaform_bound_typed_native.py')
F = load('long_native_contract', ROOT/'scripts/derived-lambdaform-reference-long-source.py')
S = load('long_native_types', ROOT/'scripts/derived-lambdaform-reference-long-support-source.py')
U64 = BASE.U64
MASK = (1 << 64) - 1


def replay(shape, bindings, parameters, results, caller):
    assert len(parameters) == len(shape['parameter_local_slots'])
    locals_ = dict(zip(shape['parameter_local_slots'], parameters))
    stack, records = [], []
    fields = {row['constant']: row for row in bindings}
    sites = {row['constant']: row for row in shape['invoke_sites']}
    for op in shape['program']:
        opcode = op['opcode']
        if opcode in (25, 42, 43, 44, 45, 21, 26, 27, 28, 29, 22, 30, 31, 32, 33):
            value = locals_[op['operand']['Local']]
            stack.append(value & (0xffffffff if opcode in (21, 26, 27, 28, 29) else MASK))
        elif opcode in (58, 75, 76, 77, 78, 54, 59, 60, 61, 62, 55, 63, 64, 65, 66):
            value = stack.pop()
            locals_[op['operand']['Local']] = value & (
                0xffffffff if opcode in (54, 59, 60, 61, 62) else MASK)
        elif opcode == 1:
            stack.append(0)
        elif 2 <= opcode <= 8:
            stack.append((opcode - 3) & 0xffffffff)
        elif opcode in (9, 10):
            stack.append(opcode - 9)
        elif opcode == 89:
            stack.append(stack[-1])
        elif opcode == 192:
            pass
        elif opcode == 180:
            field, receiver = fields[op['operand']['Constant']], stack.pop()
            assert receiver == parameters[0] and field['offset'] % 8 == 0
            stack.append(U64.from_address(receiver + field['offset']).value)
        elif opcode == 182:
            cp = op['operand']['Constant']
            descriptor = sites[cp]['invocation_descriptor']
            arguments, result = F.signature(descriptor, allow_zero_user=True)
            values = [stack.pop() for _ in arguments][::-1]
            receiver, count = stack.pop(), len(arguments)
            records.append([receiver, count, S.return_type_id(descriptor), caller, cp, 2,
                            count + 1, 0, receiver, *values])
            if result != 'V':
                value = results[len(records) - 1]
                stack.append(value & (0xffffffff if result == 'I' else MASK))
        elif opcode in (172, 173, 176, 177):
            result = 0 if opcode == 177 else stack.pop()
            assert not stack and op is shape['program'][-1]
            return records, result
        else:
            raise AssertionError('Separate native replay required for opcode ' + str(opcode))
    raise AssertionError('Missing original terminal return')


def expected_calls(shape, bindings, parameters, results, caller):
    return replay(shape, bindings, parameters, results, caller)[0]


types_match = types.FunctionType(TYPED.types_match.__code__, dict(
    TYPED.types_match.__globals__, S=S), TYPED.types_match.__name__)

VARIATIONS = """variations=[(parameters,defaults)]
    if shape['entry_result_descriptor'] == 'J':
        assert shape['program'][-2]['opcode'] == 182 and shape['program'][-1]['opcode'] == 173
        for value in LONG_BITS:
            variations.append((parameters, defaults[:-1] + [value]))
    for index, descriptor in enumerate(shape['parameter_descriptors']):
        if descriptor == 'J':
            for value in (0,1,0xffffffff,0x100000000,0x7fffffffffffffff,
                          0x8000000000000000,0xffffffffffffffff,
                          0x123456789abcdef0,0xfedcba9876543210,0x0000000180000001):
                changed=parameters[:];changed[index]=value
                variations.append((changed,defaults))"""
_run, SUITE_SOURCE_INVERSE = F.H.project(BASE.run, [
    ('variations=[(parameters,defaults)]', VARIATIONS),
    (";return fn(T.byref(ctx)if ctx is not None else None,argv)", """
        original = bytes(argv) if argv is not None else None
        result = fn(T.byref(ctx) if ctx is not None else None, argv)
        assert argv is None or bytes(argv) == original
        return result"""),
    ('call(name,ctx,params)==0 and ctx.kind==ctx.pending==0',
     'call(name,ctx,params)==replay(shape,fields,params,values,cid)[1] and ctx.kind==ctx.pending==0'),
    ('call(entry,ctx)==0 and root.value==data and ctx.kind==ctx.pending==0',
     'call(entry,ctx)==replay(shape,fields,parameters,defaults,cid)[1] and root.value==data and ctx.kind==ctx.pending==0'),
    ("return g['poly_count'].value==len(expected)and all(list(records[i*RECORD_WORDS:i*RECORD_WORDS+len(row)])==row for i,row in enumerate(expected))",
     "return g['poly_count'].value==len(expected)and all(list(records[i*RECORD_WORDS:i*RECORD_WORDS+len(row)])==row for i,row in enumerate(expected))and types_match(g,shape)"),
], dict(F=F, replay=replay, expected_calls=expected_calls, peers=TYPED.peers,
        types_match=types_match, LONG_BITS=TYPED.LONG_BITS, __file__=__file__))


def run(args):
    ns = F.N.read(F.A.artifact(args.namespace))
    machine = F.N.read(F.A.artifact(args.compiled))
    proof = F.N.read(ns['definition_source'])
    long_input = 'J' in proof['input_parameter_descriptors']
    long_result = proof['entry_result_descriptor'] == 'J'
    assert proof['schema'] == F.SCHEMA and (long_input or long_result)
    if long_result:
        shape = proof['entry_shape']
        last, = [site for site in shape['invoke_sites'] if shape['invoke_PCs'][-1] in site['invoke_PCs']]
        assert S.return_type_id(last['invocation_descriptor']) == S.LONG_ID
        assert not shape['expected_reference_maps'][-1]['operand_values']
    for unit in machine['units']:
        assert not os.path.samefile(F.N.checked(unit['object']),
                                    F.N.checked(unit['canonical_object']))
    _run(args)
    target = args.output/'verification.json'
    value = json.loads(target.read_bytes())
    value.update(full64bit_arguments_sign_and_high_bits_checked=long_input,
                 long_result_bits_checked=list(TYPED.LONG_BITS) if long_result else [],
                 argv_unchanged=True,
                 logical_argv_has_no_category2_padding=True,
                 raw_type_vectors_checked=True,
                 category2_parameter_local_slots_checked=long_input,
                 actual_entry_descriptor=proof['entry_shape']['parameter_descriptors'],
                 actual_result_descriptor=proof['entry_result_descriptor'],
                 native_suite_Source_inverse=SUITE_SOURCE_INVERSE)
    value['inputs'] += [F.A.artifact(module.__file__) for module in (BASE, TYPED, F, S)]
    for ref in value['inputs']:
        F.A.checked(ref)
    target.write_text(json.dumps(value, indent=2) + '\n', encoding='utf8')
    print(json.dumps(dict(verified=True, cases=value['case_count'],
                         receipt=F.A.artifact(target))), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('namespace', 'compiled', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    run(parser.parse_args())
