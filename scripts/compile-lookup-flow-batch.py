"""Compile every pending, observed LambdaForm group in a single build step.

The caller supplies the current native build context and its paired assembler.
Only a complete, verified batch is returned to the link planner. This module
does not launch a process to run the game or add a launcher action.
"""
from pathlib import Path
import importlib.util
import os


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('compile_flow_assembler',
                                               Path(__file__).with_name('assemble-lookup-flow-batch.py'))
ASM = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ASM)
EMIT = ASM.EMIT
BATCH = EMIT.M
require = ASM.require


def schedule(io, context):
    """Preserve source order and distinguish original bytecode from its descriptors."""
    source = context['current_all_request_groups']
    observed = io.read(source)
    require(observed['actual_build'] == context['actual_parent_ref']
            and observed['actual_PE'] == context['current_PE']
            and observed['observed_build'] != observed['actual_build']
            and observed['observed_PE'] != observed['actual_PE'],
            'Requests must have been captured independently for this native build')
    selected = BATCH.select(io, context, source)
    require(selected and [ref for _, ref in selected] == observed['group_refs'],
            'Every requested definition must be accounted for')
    items, processes = [], set()
    for ordinal, (family, ref) in enumerate(selected):
        group = io.read(ref)
        pids = group['processes']
        require(pids and all(type(pid) is int and pid > 0 for pid in pids)
                and len(group['captures']) == len(group['original_classes']) == len(pids)
                and len(set(pids)) == len(pids) and not processes.intersection(pids)
                and all(c['digest'] == group['digest'] for c in group['original_classes']),
                'Each capture must supply one original class and belong to one group')
        processes.update(pids)
        items.append(dict(ordinal=ordinal, family=family, request_group=ref,
                          class_file=group['original_classes'][0], observations=len(pids)))
    return items


def reconcile(items, prepared, emitted, assembled, parent, source):
    """Reject partial, reordered, mixed-generation or unverified stage outputs."""
    for row in (prepared, emitted, assembled):
        require(row['verified'] and row['actual_parent'] == parent and row['namespace'] == prepared['namespace']
                and len(row['groups']) == len(items), 'Every stage must use the same complete namespace')
    require(items and prepared['request_groups'] == source and emitted['all_original_Code_CP_PC_preserved']
            and assembled['all_original_Code_CP_PC_preserved'] and assembled['all_paired_COFF_equal'],
            'Source and machine verification required')
    for item, group, code, result in zip(items, prepared['groups'], emitted['groups'], assembled['groups']):
        require(all(group[k] == item[k] for k in ('ordinal', 'family', 'request_group'))
                and code['group'] == group and code['family'] == item['family']
                and all(result[k] == code[k] for k in ('group', 'family', 'emission', 'preparation', 'carrier')),
                'A compiled group no longer identifies the original request')
    units = assembled['units']
    require(len(units) == len({u['role'] for u in units}) == 2*len(items)
            and all(u['complete_COFF_equal'] for u in units), 'Expected two verified objects per template')


def compile_pending(io, context, kernel_origin, evidence, prototypes, assembler, output, *,
                    capacity=8, progress=None):
    """Build one immutable generation. Publish verification.json only after all comparisons."""
    output = Path(output).resolve()
    require(output.is_relative_to(ROOT/'.boom') and not os.path.lexists(output),
            'A fresh, ignored project output directory is required')
    require(type(capacity) is int and capacity > 0, 'Positive per-template capacity required')
    parent, source = context['actual_parent_ref'], context['current_all_request_groups']
    items = schedule(io, context)
    prototypes = tuple(prototypes)
    inputs = [source, parent, evidence, context['current_PE'], context['namespace_ref'], context['current_compiler']]
    inputs.extend(io.artifact(p) for p in (__file__, ASM.__file__, EMIT.__file__, BATCH.__file__, assembler.__file__))
    inputs.extend(io.artifact(p) for p in prototypes)
    inputs.extend(item[k] for item in items for k in ('request_group', 'class_file'))
    for ref in inputs:
        io.checked(ref)

    def report(stage, index, family):
        if progress:
            progress(stage, index, family)

    output.mkdir(parents=True)
    prep = BATCH.prepare(io, context, kernel_origin, evidence, source, output/'prepared', prototypes,
                         capacity=capacity, progress=report)
    emitted = EMIT.emit(io, context, kernel_origin, evidence, prep, output/'emitted',
                        progress=lambda i, f: report('emit', i, f))
    assembled = ASM.assemble(io, context, assembler, prep, emitted, output/'objects',
                             progress=lambda i, f: report('assemble', i, f))
    batch, code, machine = map(io.read, (prep, emitted, assembled))
    require(batch['actual_namespace'] == context['namespace_ref'] and code['batch'] == prep
            and machine['emission'] == emitted, 'Disconnected build stages')
    reconcile(items, batch, code, machine, parent, source)
    namespace = io.read(batch['namespace'])
    existing, slots = context['namespace'], namespace['slots']
    require(len(slots) == capacity*len(items) and namespace['all_slots'] == existing['all_slots']+slots
            and namespace['templates'][:len(existing['templates'])] == existing['templates']
            and len(namespace['templates']) == len(existing['templates'])+len(items),
            'Previous template and slot assignments must remain unchanged')
    for item, group in zip(items, machine['groups']):
        i = item['ordinal']
        template = namespace['templates'][len(existing['templates'])+i]
        selected = slots[i*capacity:(i+1)*capacity]
        require(template['class_file'] == item['class_file'] == io.read(group['carrier'])['raw_Classfile']
                and all(s['template_index'] == template['index'] and s['class_file'] == item['class_file']
                        for s in selected), 'Assigned slots must retain the exact original class')
        item.update(template_index=template['index'], types=[s['type_id'] for s in selected])
        inputs.extend(group[k] for k in ('machine', 'Code', 'support', 'emission', 'carrier'))
    inputs.extend([prep, emitted, assembled, batch['namespace']])
    inputs.extend(unit[k] for unit in machine['units'] for k in ('object', 'canonical_object'))
    for ref in inputs:
        io.checked(ref)
    return io.save(output/'verification.json', dict(
        verified=True, actual_parent=parent, actual_PE=context['current_PE'], request_groups=source,
        previous_namespace=context['namespace_ref'], namespace=batch['namespace'], groups=items,
        prepared=prep, emitted=emitted, assembled=assembled, object_count=len(machine['units']),
        slots=len(slots), inputs=inputs, linked=False, executed=False, full_game_ready=False))
