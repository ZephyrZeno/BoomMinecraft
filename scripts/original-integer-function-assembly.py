"""Emit checked Windows x64 calls for exact Integer Function adapters."""
import importlib.util
from pathlib import Path
import re


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


F = _load('original-integer-function')
T = _load('normal-lambda-private-interface-assembly')
PUBLIC = _load('normal-lambda-public-instance-assembly')
require = F.require


def virtual(plan):
    return F.domain(plan) and plan['implementation']['reference_kind'] == 5


# Replay the original site, owner flags and entire dispatch table, including
# errors. The bridge never calls an overridable declaration directly.
_binding = F.clone(PUBLIC.binding, F=F, domain=virtual)


def binding(sources, plan, selection, available):
    require(selection['dispatch_rows_pruned'] is False, 'Full virtual dispatch required')
    result = _binding(sources, plan, selection, available)
    if result['kind'] == 'source-final-normal-entry':
        # PUBLIC.binding replays the Class flags, method and selected Code.
        # A pending stub must never stand in for either half of that entry.
        member = plan['implementation_member']
        entry = 'boom_m' + str(member['method'])
        require(result['label'] == entry and result['original_member'] == member
                and (result['final_owner'] or result['final_member'])
                and result['normal_entry_not_body'] and not result['direct_declaration_body']
                and not result['declaring_owner_initialized']
                and result['receiver_heap_and_assignability_and_null_checked']
                and all(symbol in available and symbol not in selection['unprovided_diagnostic_symbols']
                        for symbol in (entry, entry + '_body')),
                'Expected a selected final getter with a checked normal entry')
        return result
    require(result['kind'] == 'ordinary-original-dispatch'
            and re.fullmatch(r'boom_batch_call_\d+_\d+_182', result['label']),
            'Expected an original invokevirtual adapter')
    table = result['ordinary_dispatch']['table']
    targets = {row['target'] for row in table['rows']} | {table['array_target']}
    for uid in targets - {None}:
        label = 'boom_m' + str(uid)
        require(str(uid) in selection['selected_methods'] and label in available
                and label not in selection['unprovided_diagnostic_symbols'],
                'Missing concrete virtual target for integer conversion')
    return result


def _lower(g, sources, raw, code, *, route):
    plan, mid = g['contract'], g['methods'][2]['id']
    load, cast, invoke, static, ret = F.C.I.stream(code)
    require([op['opcode'] for op in (load, cast, invoke, static, ret)] == [25, 192, 182, 184, 176]
            and load['operand']['Local'] == 1, 'Expected a single reference and two calls')
    wrapper = plan['integer_adapter']['member']
    target = plan['implementation_member']
    if virtual(plan):
        receiver, callee = target, wrapper
        first = route['label']
    else:
        require(route is None, 'Static factory must unbox on final Integer')
        receiver, callee = wrapper, target
        first = 'boom_m' + str(receiver['method'])
    second = 'boom_m' + str(callee['method'])
    loader = plan['host']['origin']['loader']
    cast_type = sources.ty(loader, plan['instantiated_arguments'][0])['id']
    require(cast_type == receiver['class_id'] and raw.class_name(cast['operand']['Constant']) == receiver['owner'],
            'Wrong receiver class for Integer adapter')
    calls = []
    for op, expected, label in ((invoke, receiver, first), (static, callee, second)):
        member = raw.member(op['operand']['Constant'])
        cls = sources.lookup(loader, member['owner'])
        require(not member['interface'] and cls is not None
                and F.C.source_member(sources, cls, member['name'], member['descriptor']) == expected,
                'Different original Integer adapter method')
        calls.append(dict(PC=op['pc'], opcode=op['opcode'], original_member=expected, label=label,
                          direct_normal_envelope=label.startswith('boom_m'),
                          declaring_owner_initialized=op['opcode'] == 184))
    # The checked closure template inserts both Context32 guards after each
    # context-bearing call. Keep the signed int in the frame across class init.
    def pc(op):
        return T.T.pc_source(mid, op['pc'])

    cell = f'QWORD PTR [rsp+{T.STACK_BASE}]'
    text = f'''{pc(load)} mov rax,QWORD PTR [r12+8]
 mov {cell},rax
{pc(cast)} mov rax,{cell}
 test rax,rax
 jz lambda_m{mid}_cast
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,rax
 call boom_heap_contains
 test eax,eax
 jz lambda_m{mid}_bad
lambda_m{mid}_cast:
 mov rcx,{cell}
 lea rdx,boom_runtime_type_map
 lea r8,boom_t{cast_type}
 mov r9,rbx
 call boom_runtime_cast
 mov {cell},rax
{pc(invoke)} mov rax,{cell}
 test rax,rax
 jz lambda_m{mid}_null
 mov QWORD PTR [rsp+64],rax
 mov rcx,rbx
 lea rdx,[rsp+64]
 call {first}
 movsxd rax,eax
 mov {cell},rax
{pc(static)} lea rcx,boom_class{callee['class_id']}
 mov rdx,rbx
 call boom_class_ensure32
 mov rax,{cell}
 mov QWORD PTR [rsp+64],rax
 mov rcx,rbx
 lea rdx,[rsp+64]
 call {second}
 mov {cell},rax
{pc(ret)} mov rax,{cell}
 mov QWORD PTR [rsp+320],rax
'''
    program = [dict(PC=op['pc'], opcode=op['opcode'], stack_before=int(op is not load), stack_after=int(op is not ret))
               for op in (load, cast, invoke, static, ret)]
    dispatch = route is not None and route['kind'] == 'ordinary-original-dispatch'
    return text, dict(actual_program=program, maximum_operand_stack_cells=1, original_calls=calls,
                      original_dispatch=route, target_original_normal_entry=None if dispatch else (first if route else second),
                      virtual_override_selection_required=dispatch, owner_initialization_at_SAM=True)


# Reuse ctor, factory, trace, first-failure cleanup and automatic call guards.
_body, BODY_SOURCE = F.H.project(T.body, [
    (r'runtime_cast|m\d+', r'runtime_cast|m\d+|batch_call_\d+_\d+_182'),
    ("check('boom_batch_virtual_invoke'not in guarded,'Private target cannot select receiver overrides')",
     "check('boom_batch_virtual_invoke'not in guarded,'Expected an original adapter or normal entry')"),
    ("target_original_normal_entry='boom_m'+str(p['implementation_member']['method']),\n"
     "        private_REF9_preserved=True,virtual_override_selection_required=False,owner_initialization_at_SAM=False,",
     "exact_integer_conversion=True,"),
], dict(F=F, V=F))


def body(record, sources, selection, available):
    plan = record['contract']
    route = binding(sources, plan, selection, available) if virtual(plan) else None

    def lower(g, inputs, raw, code):
        return _lower(g, inputs, raw, code, route=route)

    text, proof = F.clone(_body, lower=lower)(record, sources)
    calls = [row['callee'] for row in proof['Context_kind_and_pending_guarded_calls']
             if row['procedure'] == 'boom_m' + str(record['methods'][2]['id']) + '_body']
    require(calls[-3:] == [proof['original_calls'][0]['label'], 'boom_class_ensure32',
                            proof['original_calls'][1]['label']], 'Missing guarded Integer call')
    return text, proof
