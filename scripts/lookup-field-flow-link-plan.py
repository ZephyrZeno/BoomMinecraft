"""Bind one compiled ordinary getter to its loading directory and link selection."""
from pathlib import Path
import importlib.util


def load(name):
    spec = importlib.util.spec_from_file_location('field_link_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


R = load('lookup-field-flow-runtime-source')
ARCHIVE = load('lookup-flow-archive-source')
LINK = load('lookup-flow-link-plan')
archive_names, require = ARCHIVE.archive_names, R.require


def original_calls(proof):
    shape = proof['entry_shape']
    order = R.F.getter(shape)['original_call_PCs']
    bindings = {row['constant']: row for row in proof['method_bindings']}
    require(len(bindings) == len(proof['method_bindings']) == 6, 'Expected five calls and one ClassData initializer')
    entry = []
    for pc, item in zip(order, shape['calls'], strict=True):
        row = bindings[item['constant']]
        uid = row['method_uid']
        require(row['member'] == item['member'] and row['opcode'] == item['opcode']
                and row['native_provider_required'] == (item['opcode'] == 182), 'Wrong field invocation binding')
        target = (f"boom_derived_virtual_{row['holder']}_{uid}" if item['opcode'] == 182 else f'boom_m{uid}')
        entry.append((pc, target))
    init = bindings[proof['classdata_constant']]
    require(init['opcode'] == 184 and init['Java_body_required'] and init['member']['name'] == 'classData',
            'Original ClassData method required')
    init_call, = [op for op in proof['original_initializer_program'] if op['opcode'] == 184]
    require(init_call['operand'] == dict(Constant=proof['classdata_constant']), 'Wrong ClassData call operand')
    return {'invoke': entry, '<clinit>': [(init_call['pc'], 'boom_m' + str(init['method_uid']))]}


def calls(slots, methods, reviewed):
    """Use original bytecode order. Repeated targets in different slots remain distinct."""
    expected = [(m['id'], pc, label) for slot in slots for m in slot['methods'] for pc, label in methods[m['name']]]
    require(slots and len(expected) == 6 * len(slots) and len(reviewed) == len(expected)
            and len(set((uid, pc) for uid, pc, _ in expected)) == len(expected), 'Expected complete getter call inventory')
    seen, previous = set(), -1
    for (uid, pc, target), row in zip(expected, reviewed, strict=True):
        offset = row['offset']
        relative = row['relative_to_function']
        require((row['method'], row['pc'], row['symbol']) == (uid, pc, target)
                and type(offset) is int and type(relative) is int and 0 <= relative <= offset
                and offset >= previous and (uid, relative) not in seen, 'Wrong call order, target or instruction location')
        seen.add((uid, relative))
        previous = offset + 5
    return [dict(r, body=f"boom_m{r['method']}_body") for r in reviewed]


def plan(io, context):
    refs = context['candidate_Source_proofs']
    prep = io.read(refs['preparation'])
    ns = context['master']
    target, nsref = context['actual_parent_ref'], context['namespace_ref']
    machine, review = io.read(refs['machine']), io.read(refs['call_review'])
    proof = io.read(prep['definition_source'])
    require(context['candidate']['verified'] and context['candidate']['actual_parent'] == target
            and context['candidate']['namespace'] == nsref and not context['candidate']['linked']
            and ns['old_namespace'] == context['old_ref'] and ns['parent'] == target
            and all(row['verified'] and row['namespace'] == nsref and row['actual_parent'] == target
                    for row in (prep, machine, review))
            and review['original_PCs_and_relative_calls_checked'] and refs['machine'] in review['inputs']
            and proof['verified'] and proof['class_file'] == ns['class_file'] and proof['capture'] == prep['capture']
            and proof['parent_build'] != target, 'Getter must retain the selected clean parent and diagnostic origin')
    view = R.group_view(ns, prep, refs['preparation'])
    part, = R.R.FLOW.BASE.partition(view)
    index = part['template_index']
    require(index == len(context['old']['templates']) and part['slots'] == ns['slots']
            and len(machine['units']) == 2 and machine['complete_COFF_equal'], 'One complete new getter required')
    carrier = io.read(machine['compiler_slots'])
    require(carrier['raw_Classfile'] == proof['class_file'] and carrier['namespace'] == nsref
            and carrier['actual_parent'] == target and carrier['template'] == prep['template']
            and len(carrier['slots']) == len(ns['slots']), 'Wrong compiler carrier')
    for slot, compiled in zip(ns['slots'], carrier['slots'], strict=True):
        require(compiled['definition']['runtime_type_id'] == slot['type_id'] and not compiled['call_sites']
                and slot['definition_profile'] == R.F.FIELD.PROFILE
                and [(m['id'], m['name'], m['descriptor']) for m in slot['methods']] ==
                    [(m['method_uid'], m['name'], m['descriptor']) for m in compiled['methods']],
                'Compiler identities differ from the selected class slots')
    additions = []
    for u in machine['units']:
        require(not u.get('previous') and u['role'] not in context['units'] and u['object'] not in context['objects']
                and u['complete_COFF_equal'] and context['candidate']['new_units'].count(u) == 1,
                'Both new objects must be included exactly once')
        additions.append(dict(role=u['role'], object=u['object']))
    linked_calls = calls(ns['slots'], original_calls(proof), review['original_calls'])
    inputs = [context['candidate_ref'], refs['preparation'], refs['machine'], refs['call_review'],
              nsref, target, context['old_ref'], machine['compiler_slots'], prep['definition_source'],
              prep['capture'], proof['class_file'], io.artifact(__file__), io.artifact(R.__file__),
              io.artifact(R.F.__file__), io.artifact(LINK.__file__), io.artifact(ARCHIVE.__file__)]
    for ref in inputs:
        io.checked(ref)
    return dict(verified=True, parent=target, namespace=nsref, parent_objects=len(context['objects']),
                template_index=index, profile=R.F.FIELD.PROFILE, slots=len(ns['slots']),
                additions=additions, ordinary_calls=linked_calls, inputs=inputs, linked=False, full_game_ready=False)


def project(io, context, plan_ref):
    recorded = io.read(plan_ref)
    require(recorded == plan(io, context), 'Getter declarations or object selection changed')
    return {recorded['template_index']: recorded['profile']}, [plan_ref, *recorded['inputs']]
