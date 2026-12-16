"""Match original JAR Manifest constructors to a stack-checked Win64 build."""
import importlib.util
from pathlib import Path


spec = importlib.util.spec_from_file_location(
    'manifest_stack', Path(__file__).with_name('assemble-java-stack-budget.py'))
STACK = importlib.util.module_from_spec(spec)
spec.loader.exec_module(STACK)
need = STACK.require


def resolve(io, build_ref, pe_ref, models):
    """Return original objects for archive checks, plus the exact linked owner records.

    The archive records the assembler inputs before stack instrumentation. Resolve
    only through the plan belonging to the verified image. Recompute the policy
    for every distinct constructor owner from its own source and COFF inventory.
    """
    build, image = io.read(build_ref), io.read(pe_ref)
    plan = io.read(build['guard_plan'])
    raw, linked = plan['raw_objects'], plan['objects']
    need(plan['verified'] and build['verified'] and image['verified']
         and image['actual_build'] == build_ref and image['EXE'] == build['EXE']
         and image['complete_named_relocation_closure']
         and image['linked_object_count'] == len(linked) and build['objects'] == linked
         and image['depth_guards']['sites'] == plan['sites'],
         'Expected the stack plan of the verified executable')
    changes, helper = STACK._retained((raw, plan), raw)
    if helper:
        io.checked(helper['object'])
    resolved = {}
    for model in models:
        need(model['actual_Code_owners'], 'Missing Manifest constructor owners')
        for owner in model['actual_Code_owners']:
            obj, asm = owner['object'], owner['assembly']
            need(raw.count(obj) == 1, 'Manifest object must have one original slot')
            index = raw.index(obj)
            if index in resolved:
                need(resolved[index]['assembly'] == asm, 'Conflicting Manifest source for one slot')
                continue
            target = linked[index]
            need(linked.count(target) == 1, 'Ambiguous linked Manifest owner')
            count = STACK.inventory(io.checked(obj).read_bytes())
            source = io.checked(asm)
            if count:
                _, policy = STACK.SOURCE.project(source.read_bytes(), count)
                need(index in changes and changes[index]['policy'] == policy and obj not in linked,
                     'Manifest constructor stack projection differs')
            else:
                need(index not in changes and target == obj, 'Unexpected Manifest substitution')
            io.checked(target)
            resolved[index] = dict(index=index, assembly=asm, original=obj, linked=target, sites=count)
    need(resolved, 'No Manifest constructors selected')
    return raw, [resolved[i] for i in sorted(resolved)]
