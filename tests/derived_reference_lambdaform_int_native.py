"""Execute emitted int-result Code against bounded, controlled ASM services.

Replay original instructions independently; retain intermediate Object identity,
exact int truncation, every call argument/signature and first-error semantics.
These peers are not original MethodHandles, a managed heap, GC or game startup.
"""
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


BASE = load('int_native_controlled_peers', ROOT / 'tests/derived_reference_lambdaform_void_native.py')
F = load('int_native_original_contract', ROOT / 'scripts/derived-reference-lambdaform-int-source.py')
S = load('int_native_return_types', ROOT / 'scripts/derived-reference-lambdaform-int-support-source.py')
U64 = BASE.U64


def replay(shape, bindings, parameters, results, caller):
    """A value interpreter for the qualified original instructions, not emitted ASM."""
    locals_, stack, records = dict(enumerate(parameters)), [], []
    fields = {row['constant']: row for row in bindings}
    sites = {row['constant']: row for row in shape['invoke_sites']}
    result = None
    for op in shape['program']:
        opcode = op['opcode']
        if opcode in (25, 42, 43, 44, 45, 21, 26, 27, 28, 29):
            stack.append(locals_[op['operand']['Local']])
        elif opcode in (58, 75, 76, 77, 78, 54, 59, 60, 61, 62):
            locals_[op['operand']['Local']] = stack.pop()
        elif opcode == 1:
            stack.append(0)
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
            count = F.object_parameters(descriptor, allow_zero_user=True)
            arguments = [stack.pop() for _ in range(count)][::-1]
            receiver, ret = stack.pop(), S.return_type_id(descriptor)
            records.append([receiver, count, ret, caller, cp, 2, count + 1, 0, receiver, *arguments])
            value = results[len(records) - 1]
            stack.append(value & 0xffffffff if descriptor.endswith(')I') else value)
        elif opcode == 172:
            result = stack.pop()
            assert not stack
        else:
            raise AssertionError('Unqualified interpreter opcode ' + str(opcode))
    assert result is not None
    return records, result


def expected_calls(shape, bindings, parameters, results, caller):
    return replay(shape, bindings, parameters, results, caller)[0]


def expected_result(shape, bindings, parameters, results, caller):
    return replay(shape, bindings, parameters, results, caller)[1]


VARIATIONS = """variations=[(parameters,defaults)]
    for index, pc in enumerate(shape['invoke_PCs']):
        cp=next(op['operand']['Constant'] for op in shape['program'] if op['pc']==pc)
        site=next(site for site in shape['invoke_sites'] if site['constant']==cp)
        if site['invocation_descriptor'].endswith(')I'):
            for value in (0,1,-1,0x7fffffff,-0x80000000,0x12345678,0xfeedbeef80000001):
                changed=defaults[:];changed[index]=value&0xffffffffffffffff
                variations.append((parameters,changed))"""
_run, SUITE_SOURCE_INVERSE = F.H.project(BASE.run, [
    ('variations=[(parameters,defaults)]', VARIATIONS),
    ('call(name,ctx,params)==0 and ctx.kind',
     'call(name,ctx,params)==expected_result(shape,fields,params,values,cid) and ctx.kind'),
    ("good(entry,'cold_ClassData',call(entry,ctx)==0 and root.value==data",
     "good(entry,'cold_ClassData',call(entry,ctx)==expected_result(shape,fields,parameters,defaults,cid) and root.value==data"),
    ('repeated_CP_occurrences_preserved=True', 'all_original_CP_occurrences_preserved=True'),
], dict(F=F, expected_calls=expected_calls, expected_result=expected_result, __file__=__file__))


def run(args):
    _run(args)
    target = args.output / 'verification.json'
    result = json.loads(target.read_bytes())
    result.update(exact_int_results_and_32bit_truncation_checked=True,
                  intermediate_Object_identity_checked=True, native_suite_Source_inverse=SUITE_SOURCE_INVERSE)
    result['inputs'] += [F.A.artifact(BASE.__file__), F.A.artifact(S.__file__)]
    for ref in result['inputs']:
        F.A.checked(ref)
    target.write_text(json.dumps(result, indent=2) + '\n', encoding='utf8')
    print(json.dumps(dict(verified=True, int_native_receipt=F.A.artifact(target))), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('namespace', 'compiled', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    run(parser.parse_args())
