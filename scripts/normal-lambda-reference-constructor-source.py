"""Original public REF8 constructors with complete shared-CP provenance.

This build-time profile accepts zero captures and up to fifteen reference
arguments. It preserves original access, module, loader, Class and Code checks.
No identities are allocated and no game graph is admitted here.
"""
import copy
import hashlib
import importlib.util
from pathlib import Path
import re
import types

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / filename)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


BASE = load('reference_constructor_original_rules', 'normal-lambda-initializer-source.py')
SHARED = load('reference_constructor_original_occurrences', 'normal-lambda-shared-cp-source.py')
CALLERS = load('reference_constructor_original_callers', 'normal-lambda-instance-cohort-source.py')
C = BASE.C
require = C.require
RULE = 'normal-lambda-public-reference-constructor-cohort-v1'


def ordinary_constructor(sources, cls, member):
    proof = BASE.ordinary_constructor(sources, cls, member)
    raw = sources.raw(cls)
    method, = [m for m in raw.methods
               if (m['name'], m['descriptor']) == (member['name'], member['descriptor'])]
    code = raw.code(method)
    require(code is not None and hashlib.sha256(code['bytes']).hexdigest() == member['code_sha256'],
            'Exact original constructor Code digest required')
    return proof


_edits = [(e['before'], e['after']) for e in BASE.CTOR_SOURCE_INVERSE['edits']]
_edits += [
    ("require(not captures and len(declared_args)>0,'Public reference-argument constructor required')",
     "require(not captures and len(declared_args)<=15,'Public reference constructor must fit receiver plus15 arguments')"),
    ("require(len(occurrences)==1,'shared_constant_pool_entry_multiple_instructions_deferred')",
     "require(occurrences,'All original constructor factory occurrences required')"),
    ('source_instruction=occurrences[0],binding_label=',
     'source_instruction=occurrences[0],source_instructions=occurrences,binding_label='),
]
_site, SOURCE_INVERSE = BASE.project(BASE.PUBLIC.instance_site, _edits,
                                    dict(RULE=RULE, ordinary_constructor=ordinary_constructor))


def site(sources, host, constant):
    raw = sources.raw(host)
    require(type(constant) is int and 0 < constant < len(raw.cp)
            and raw.cp[constant] is not None and raw.cp[constant][0] == 18,
            'Original InvokeDynamic constant required')
    bootstrap, _ = raw.cp[constant][1]
    handle, args = raw.bootstraps[bootstrap]
    require(raw.cp[handle] is not None and raw.cp[handle][0] == 15,
            'Original bootstrap MethodHandle required')
    bsm = C.handle(raw, handle)
    require((bsm['reference_kind'], bsm['owner'], bsm['name'], bsm['descriptor'], bsm['interface'])
            == (6, C.BOOTSTRAP, 'metafactory', C.DESCRIPTOR, False), 'Exact standard metafactory required')
    require(len(args) == 3 and all(0 < i < len(raw.cp) and raw.cp[i] is not None for i in args)
            and tuple(raw.cp[i][0] for i in args) == (16, 15, 16),
            'Original MethodType/Handle/MethodType constants required')
    plan = _site(sources, host, constant)
    require(C.reference(plan['sam_result']) and C.reference(plan['instantiated_result'])
            and sources.assignable(host['origin']['loader'], plan['implementation_result'], plan['instantiated_result']),
            'Allocated object must widen to a reference SAM result')
    plan['invocation'] = dict(reference_kind=8, opcode=183, allocation_opcode=187,
                              receiver_source='new_original_target_object',
                              declared_arguments=plan['implementation_arguments'],
                              effective_arguments=[plan['implementation_result']] + plan['implementation_arguments'],
                              declaring_owner_initialization_requested=True,
                              target_initialization_at_factory=False,
                              exact_original_normal_member_entry_required=True,
                              virtual_override_selection_required=False,
                              result_source='allocated_object_not_void_constructor_result')
    plan['access_proof'] = 'public_original_constructor_with_original_module_and_loader_identity'
    require(plan['source_instructions'] == SHARED.occurrences(sources, host, constant),
            'Complete original constructor factory Code-PC provenance required')
    return plan


def instructions(plan):
    rows = plan['source_instructions']
    require(plan['rule'] == RULE and isinstance(rows, list) and rows
            and rows[0] == plan['source_instruction'], 'Exact constructor occurrence list required')
    require(len({(r['method'], r['pc']) for r in rows}) == len(rows), 'Duplicate constructor occurrence')
    require(all(set(r) == {'method', 'name', 'descriptor', 'pc', 'code_sha256'}
                and type(r['method']) is int and type(r['pc']) is int and r['pc'] >= 0
                and re.fullmatch('[0-9a-f]{64}', r['code_sha256']) for r in rows),
            'Whole original constructor caller identity required')
    return copy.deepcopy(rows)


def verify_contract(sources, plan):
    rows = instructions(plan)
    require(site(sources, sources.classes[plan['host']['class_id']], plan['constant']) == plan,
            'Original constructor Class/bootstrap/Code-PC contract differs')
    return rows


def instruction_origin(plan):
    rows = instructions(plan)
    first = rows[0]
    result = dict(host_method=first['method'], host_Code_sha256=first['code_sha256'],
                  site=plan['constant'], pc=first['pc'])
    if len(rows) > 1:
        result['host_instructions'] = rows
    return result


def clone(function, **bindings):
    result = types.FunctionType(function.__code__, dict(function.__globals__, **bindings),
                                function.__name__, function.__defaults__)
    result.__kwdefaults__ = copy.copy(function.__kwdefaults__)
    return result


generated_class = clone(BASE.generated_class, CTOR_RULE=RULE)
record = clone(SHARED.record, verify_contract=verify_contract, generated_class=generated_class,
               instruction_origin=instruction_origin)
selected_callers = clone(CALLERS.selected_callers, verify_contract=verify_contract)
