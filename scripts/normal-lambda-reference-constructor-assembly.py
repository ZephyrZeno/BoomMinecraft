"""Lower original reference constructor programs to x64, preserving Context32.

The private operand stack has seventeen cells: a retained allocated object,
the constructor receiver, and up to fifteen arguments. Calls enter
original normal Java envelopes. Trace cleanup preserves the first failure.
"""
import importlib.util
from pathlib import Path
import types

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / filename)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


R = load('reference_constructor_assembly_semantics', 'normal-lambda-reference-constructor-runtime-source.py')
F = R.F
P = load('reference_constructor_normal_Frame', 'normal-lambda-private-interface-assembly.py')
check = F.require
FRAME_BYTES = 496
STACK_BASE = 352
STACK_CELLS = 17


def lower(g, sources, raw, code):
    plan = g['contract']
    check(F.conversion_shape(plan), 'Unexpected constructor conversion')
    unbox = F.unbox_calls(plan)
    conversions = tuple(unbox)
    mid = g['methods'][2]['id']
    stack, program, parts, calls = [], [], [], []
    maximum = 0
    loader = plan['host']['origin']['loader']

    def cell(i):
        check(0 <= i < STACK_CELLS, 'Constructor stack must fit17 separate operand cells')
        return f'QWORD PTR [rsp+{STACK_BASE + 8*i}]'

    def guards():
        return (f' cmp DWORD PTR [rbx],0\n jne lambda_m{mid}_throw\n'
                f' cmp QWORD PTR [rbx+16],0\n jne lambda_m{mid}_throw\n')

    for op in F.C.I.stream(code):
        pc, opcode = op['pc'], op['opcode']
        before = len(stack)
        text = P.T.pc_source(mid, pc)
        if opcode == 187:
            cls = sources.lookup(loader, raw.class_name(op['operand']['Constant']))
            check(not stack and cls is not None and cls['id'] == plan['implementation_member']['class_id'],
                  'Actual new must allocate the original constructor declaring Class')
            text += f' lea rcx,boom_class{cls["id"]}\n mov rdx,rbx\n call boom_class_ensure32\n' + guards()
            text += (f' mov rcx,QWORD PTR [boom_heap_ptr]\n lea rdx,boom_layout{cls["id"]}\n'
                     f' mov r8,rbx\n call boom_object_new\n test rax,rax\n jz lambda_m{mid}_throw\n') + guards()
            text += f' mov {cell(0)},rax\n mov r14,rax\n'
            stack.append('L' + cls['name'] + ';')
        elif opcode == 89:
            check(len(stack) == 1, 'Actual constructor dup must retain the allocated object')
            text += f' mov rax,{cell(0)}\n mov {cell(1)},rax\n'
            stack.append(stack[0])
        elif opcode == 21:
            check(plan['rule'] == F.PUBLIC_INT_FUNCTION_RULE and len(stack) == 2
                  and op['operand']['Local'] == 1, 'Expected the IntFunction int local after allocation')
            text += f' movsxd rax,DWORD PTR [r12+8]\n mov {cell(2)},rax\n'
            stack.append('I')
        elif opcode == 25:
            i = op['operand']['Local']
            check(1 <= i <= len(plan['sam_arguments']) and F.C.reference(plan['sam_arguments'][i - 1]),
                  'Actual reference SAM local required')
            text += f' mov rax,QWORD PTR [r12+{8*i}]\n mov {cell(len(stack))},rax\n'
            stack.append(plan['sam_arguments'][i - 1])
        elif opcode == 192:
            check(stack and F.C.reference(stack[-1]), 'Actual constructor cast needs a reference')
            name = raw.class_name(op['operand']['Constant'])
            desc = name if name.startswith('[') else 'L' + name + ';'
            target = sources.ty(loader, desc)['id']
            label = f'lambda_constructor_owned_{mid}_{pc}'
            text += (f' mov rax,{cell(len(stack)-1)}\n test rax,rax\n jz {label}\n'
                     f' mov rcx,QWORD PTR [boom_heap_ptr]\n mov rdx,rax\n call boom_heap_contains\n'
                     f' test eax,eax\n jz lambda_m{mid}_bad\n{label}:\n'
                     f' mov rcx,{cell(len(stack)-1)}\n lea rdx,boom_runtime_type_map\n'
                     f' lea r8,boom_t{target}\n mov r9,rbx\n call boom_runtime_cast\n') + guards()
            text += f' mov {cell(len(stack)-1)},rax\n'
            stack[-1] = desc
        elif opcode == 182:
            # Keep the allocated object, receiver and any preceding arguments
            # in disjoint operand cells while reusing the outgoing argument area.
            index = len(stack) - 1
            member = raw.member(op['operand']['Constant'])
            cls = sources.lookup(loader, member['owner'])
            check(2 <= index < 17 and len(calls) < len(conversions) and conversions[len(calls)] == index - 1
                  and stack[2:index] == plan['implementation_arguments'][:index - 2]
                  and stack[index] == plan['instantiated_arguments'][index - 2]
                  and not member['interface'] and cls and cls['access'] & 0x10,
                  'Expected a final wrapper receiver in argument order')
            target = F.C.source_member(sources, cls, member['name'], member['descriptor'])
            check(target == unbox[index - 1], 'Different wrapper method')
            text += (f' cmp {cell(index)},0\n je lambda_m{mid}_null\n'
                     f' mov rax,{cell(index)}\n mov QWORD PTR [rsp+64],rax\n'
                     f' mov rcx,rbx\n lea rdx,[rsp+64]\n call boom_m{target["method"]}\n') + guards()
            primitive = plan['implementation_arguments'][index - 2]
            # Java floats travel in the low 32 bits of a normal Java result slot.
            # Zero the upper half without rounding or changing signed zero and NaN payloads.
            text += {'Z': ' and eax,1\n', 'I': ' movsxd rax,eax\n', 'F': ' mov eax,eax\n'}[primitive]
            text += f' mov {cell(index)},rax\n'
            stack[index] = primitive
            calls.append(dict(PC=pc, opcode=182, original_member=target, normal_Java_envelope=True,
                              argument=index - 1, unboxing=True, primitive_widening=False))
        elif opcode == 183:
            member = raw.member(op['operand']['Constant'])
            cls = sources.lookup(loader, member['owner'])
            target = F.C.source_member(sources, cls, member['name'], member['descriptor'])
            args, result = F.C.P.signature(member['descriptor'])
            argc = 1 + len(args)
            check(target == plan['implementation_member'] and member['name'] == '<init>' and result == 'V'
                  and argc <= 16 and len(stack) == argc + 1, 'Exact original constructor receiver/arguments required')
            if conversions or plan['rule'] == F.PUBLIC_INT_FUNCTION_RULE:
                check(stack[2:] == args and len(calls) == len(conversions), 'Missing constructor operand')
            for i in range(argc):
                text += f' mov rax,{cell(i+1)}\n mov QWORD PTR [rsp+{64+8*i}],rax\n'
            text += f' mov rcx,rbx\n lea rdx,[rsp+64]\n call boom_m{target["method"]}\n' + guards()
            stack = stack[:1]
            calls.append(dict(PC=pc, opcode=183, original_member=target, normal_Java_envelope=True,
                              constructor_RAX_discarded=True))
        elif opcode == 176:
            check(len(stack) == 1 and F.C.reference(stack[0]), 'Return the retained allocated object')
            text += f' mov rax,{cell(0)}\n mov QWORD PTR [rsp+320],rax\n'
            stack = []
        else:
            check(False, 'Unsupported actual reference constructor opcode ' + str(opcode))
        maximum = max(maximum, len(stack))
        program.append(dict(PC=pc, opcode=opcode, stack_before=before, stack_after=len(stack)))
        parts.append(text)
    expected_calls = 1 + len(conversions)
    check(program and program[-1]['opcode'] == 176 and not stack and len(calls) == expected_calls,
          'Complete original reference constructor SAM required')
    return ''.join(parts), dict(actual_program=program, maximum_operand_stack_cells=maximum,
                                original_calls=calls, allocated_object_return_preserved=True,
                                allocation_precedes_parameter_casts=True)


_body, FRAME_SOURCE_INVERSE = F.BASE.project(P.body, [
    (' sub rsp,480', ' sub rsp,496'),
    (' .allocstack 480', ' .allocstack 496'),
    (' add rsp,480', ' add rsp,496'),
    ('private_REF9_preserved=True', 'constructor_REF8_preserved=True'),
    ('owner_initialization_at_SAM=False', 'owner_initialization_at_SAM=True'),
], dict(F=F, V=types.SimpleNamespace(semantics=R.semantics), lower=lower,
        FRAME_BYTES=FRAME_BYTES, STACK_BASE=STACK_BASE, STACK_CELLS=STACK_CELLS))


def body(g, sources):
    F.verify_contract(sources, g['contract'])
    R.semantics(Path(g['class_file']['path']).read_bytes(), g['contract'], g)
    return _body(g, sources)
