"""Original public and lookup-class REF8 constructors with complete shared-CP provenance.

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
PRIVATE_RULE = 'normal-lambda-own-private-reference-constructor-v1'
LOOKUP_RULE = 'normal-lambda-own-package-or-protected-reference-constructor-v1'
RULES = (RULE, PRIVATE_RULE, LOOKUP_RULE)
LOOKUP_ACCESS = 'same_original_lookup_class_package_or_protected_constructor'
PUBLIC_ACCESS = 'public_original_constructor_with_original_module_and_loader_identity'
PRIVATE_ACCESS = 'same_original_lookup_class_hidden_nestmate_private_constructor'


def ordinary_constructor(sources, cls, member):
    return _with_code(sources, cls, member, BASE.ordinary_constructor(sources, cls, member))


def _with_code(sources, cls, member, proof):
    raw = sources.raw(cls)
    method, = [m for m in raw.methods
               if (m['name'], m['descriptor']) == (member['name'], member['descriptor'])]
    code = raw.code(method)
    require(code is not None and hashlib.sha256(code['bytes']).hexdigest() == member['code_sha256'],
            'Exact original constructor Code digest required')
    return proof


def _own_constructor(sources, host, cls, member):
    origin = host['origin']
    require(host['id'] == cls['id'] and host['name'] == cls['name'] and origin == cls['origin']
            and not origin.get('generated') and member['class_id'] == host['id']
            and member['owner'] == host['name'] and member['class_sha256'] == origin['sha256']
            and member['loader'] == origin['loader'] and member['source_id'] == origin['source_id'],
            'Constructor must belong to the original lookup class')
    return _with_code(sources, cls, member, BASE.constructor_declaration(sources, cls, member))


def private_constructor(sources, host, cls, member):
    require(member['access'] & 7 == 2, 'Expected a private constructor')
    return _own_constructor(sources, host, cls, member)


def lookup_constructor(sources, host, cls, member):
    require(member['access'] & 7 in (0, 4), 'Expected a package-private or protected constructor')
    return _own_constructor(sources, host, cls, member)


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


# Resolve access from the original declaration before selecting the reader.
def _own_site(rule, check):
    return BASE.project(BASE.PUBLIC.instance_site, _edits + [
        ("require(not target_member['access']&8 and target_member['access']&1 and target_cls['access']&1,\n"
         "        'public_original_declared_instance_target_required')",
         "require(target_cls['id']==cls['id'], 'Constructor lookup class mismatch')"),
        ('ordinary_target=ordinary_constructor(sources,target_cls,target_member)',
         'ordinary_target=own_constructor(sources,cls,target_cls,target_member)'),
    ], dict(RULE=rule, own_constructor=check))


_private_site, PRIVATE_SOURCE_INVERSE = _own_site(PRIVATE_RULE, private_constructor)
_lookup_site, LOOKUP_SOURCE_INVERSE = _own_site(LOOKUP_RULE, lookup_constructor)


def site(sources, host, constant, *, private=False, lookup=False):
    require(type(private) is bool and type(lookup) is bool and not (private and lookup),
            'Expected one original constructor access mode')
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
    reader = _private_site if private else _lookup_site if lookup else _site
    plan = reader(sources, host, constant)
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
    plan['access_proof'] = PRIVATE_ACCESS if private else LOOKUP_ACCESS if lookup else PUBLIC_ACCESS
    if lookup:
        target = plan['implementation_member']
        plan['lookup_access'] = dict(class_id=host['id'], name=host['name'], origin=copy.deepcopy(host['origin']),
                                     method=target['method'], access=target['access'])
    if private:
        plan['private_access'] = dict(lookup_host=copy.deepcopy(host), declaring_Class=copy.deepcopy(host['origin']),
                                      target_method=plan['implementation_member']['method'], hidden_nestmate=True,
                                      STRONG=True, raw_NestHost_invented=False, original_handle_preserved=True)
    require(plan['source_instructions'] == SHARED.occurrences(sources, host, constant),
            'Complete original constructor factory Code-PC provenance required')
    return plan


def instructions(plan):
    rows = plan['source_instructions']
    require(plan['rule'] in RULES and isinstance(rows, list) and rows
            and rows[0] == plan['source_instruction'], 'Exact constructor occurrence list required')
    require(len({(r['method'], r['pc']) for r in rows}) == len(rows), 'Duplicate constructor occurrence')
    require(all(set(r) == {'method', 'name', 'descriptor', 'pc', 'code_sha256'}
                and type(r['method']) is int and type(r['pc']) is int and r['pc'] >= 0
                and re.fullmatch('[0-9a-f]{64}', r['code_sha256']) for r in rows),
            'Whole original constructor caller identity required')
    return copy.deepcopy(rows)


def verify_contract(sources, plan):
    rows = instructions(plan)
    host = sources.classes[plan['host']['class_id']]
    require(site(sources, host, plan['constant'], private=plan['rule'] == PRIVATE_RULE,
                 lookup=plan['rule'] == LOOKUP_RULE) == plan,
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


_writers = {rule: clone(BASE.generated_class, CTOR_RULE=rule) for rule in RULES}


def generated_class(plan):
    require(plan['rule'] in _writers, 'Expected a reference constructor')
    return _writers[plan['rule']](plan)


record = clone(SHARED.record, verify_contract=verify_contract, generated_class=generated_class,
               instruction_origin=instruction_origin)
selected_callers = clone(CALLERS.selected_callers, verify_contract=verify_contract)
