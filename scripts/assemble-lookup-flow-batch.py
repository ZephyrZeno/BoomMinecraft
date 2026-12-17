"""Assemble admitted LambdaForm groups and their class initialization support.

The startup compiler supplies the paired assembler. The two independent objects
are compared before they can be used by a link plan. No guest code runs here.
"""
from pathlib import Path
import importlib.util
import os
import re


def load(name):
    spec = importlib.util.spec_from_file_location('assemble_flow_'+name, Path(__file__).with_name(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


EMIT = load('emit-lookup-flow-batch')
REFERENCE = load('derived-lambdaform-reference-composition-context-source')
SPREAD = load('derived-lambdaform-spread-context-source')
require = EMIT.require


def entry_points(slots, assigned):
    """Keep method identities local to their exact slot, even for identical signatures."""
    require(slots and len(slots) == len(assigned), 'Incomplete slot list')
    exports = []
    for local, (slot, expected) in enumerate(zip(slots, assigned)):
        ids = [m['method_uid'] for m in slot['methods']]
        require(slot['local_slot'] == local and slot['definition']['runtime_type_id'] == expected['type_id']
                and [m['ordinal'] for m in slot['methods']] == [0, 1]
                and slot['methods'][1]['name'] == '<clinit>'
                and all(type(i) is int and i > 0 for i in ids) and ids == slot['definition']['methods'],
                'Method or type identity differs from the assigned slot')
        fields = ('ordinal', 'name', 'descriptor', 'access', 'code_length', 'code_sha256')
        require(len(expected['methods']) == len(ids) and all(
            original['class_id'] == expected['type_id'] and original['id'] == method['method_uid']
            and all(method[k] == original[k] for k in fields)
            for original, method in zip(expected['methods'], slot['methods'])),
            'The emitted code must match the assigned original method')
        exports.extend(f'boom_m{i}{suffix}' for i in ids for suffix in ('', '_body'))
    require(len(set(exports)) == len(exports), 'Duplicate method identity')
    return exports


def code_unit(parts, exports):
    text = '\n'.join(parts)
    procedures = re.findall(r'^\s*(boom_\w+) PROC(?: FRAME)?\s*$', text, re.M)
    require(procedures == exports and procedures == re.findall(r'^\s*(boom_\w+) ENDP\s*$', text, re.M),
            'The entry and body procedures must match the original method order')
    definitions = set(re.findall(r'^\s*(boom_\w+) (?:PROC(?: FRAME)?|LABEL|DWORD|QWORD|BYTE|WORD)\b', text, re.M))
    definitions.update(re.findall(r'^\s*(boom_\w+):$', text, re.M))
    imports = sorted(set(re.findall(r'\bboom_\w+\b', text)) - definitions)
    calls = set(re.findall(r'^\s*(?:call|jmp) (boom_\w+)$', text, re.M))
    declarations = ''.join('EXTERN '+n+':'+('PROC' if n in calls else 'BYTE')+'\n' for n in imports)
    public = ''.join('PUBLIC '+n+'\n' for n in exports)
    return 'option casemap:none\n'+declarations+public+'.code\n'+text+'\nEND\n', imports


def check_batch(context, batch, emission, batch_ref):
    groups = emission['groups']
    require(batch['verified'] and emission['verified'] and emission['batch'] == batch_ref
            and emission['actual_parent'] == batch['actual_parent'] == context['actual_parent_ref']
            and emission['namespace'] == batch['namespace'] and emission['all_original_Code_CP_PC_preserved']
            and groups and [r['group'] for r in groups] == batch['groups'],
            'A complete ordered emission from the selected native image is required')
    for ordinal, row in enumerate(groups):
        require(row['group']['ordinal'] == ordinal and row['family'] == row['group']['family']
                and row['family'] in EMIT.M.SUPPORT, 'Unexpected flow family or group order')


def check_unit(io, unit, role, source):
    require(unit['role'] == role and unit['complete_COFF_equal']
            and unit['assembly']['digest'] == source['digest'] == unit['canonical_assembly']['digest'],
            'Paired assembly must use the exact projected source')
    for key in ('assembly', 'canonical_assembly'):
        io.checked(unit[key])
    left, right = (io.checked(unit[key]) for key in ('object', 'canonical_object'))
    require(not os.path.samefile(left, right), 'Independent object outputs required')


def definition_bank(io, context):
    directory = context['units']['hidden-definition-bank-data']['assembly']
    bank_text = io.checked(directory).read_text('utf8')
    header = re.findall(r'^ QWORD (\d+),(\d+)\n DWORD 32,24,16,8$', bank_text, re.M)
    require(len(header) == 1, 'Expected one definition bank header')
    return tuple(map(int, header[0])), directory


def assemble_group(io, context, row, output, assembler, bank):
    require(not output.exists(), 'Fresh group directory required')
    return assemble_definition(io, context, row, output, assembler, bank, EMIT.support(row['family']))


def render_support(support, context, sources, *args):
    """Reuse the caller's checked source set or open one local provider scope."""
    if sources is not None:
        return support.assembly(sources, *args)
    paths = context['prefix']['base']
    batch, plan = Path(paths['batch']), Path(paths['plan'])
    with support.F.C.S.base_scope(batch, plan):
        return support.assembly(support.F.C.Sources(batch, plan), *args)


def assemble_definition(io, context, row, output, assembler, bank, support, *, sources=None,
                        projector=None):
    """Project one compiler carrier and build its paired code and initialization objects."""
    family, group = row['family'], row['group']
    if projector is None:
        projector = SPREAD if family == 'spread' else REFERENCE
    parent, namespace = context['actual_parent_ref'], group['namespace']
    local, emission, carrier = (io.read(ref) for ref in (namespace, row['emission'], row['carrier']))
    require(emission['verified'] and emission['all_actual_canonical_emission_JSON_equal']
            and emission['original_Code_CP_PC_sequences_preserved'] and emission['source_preparation'] == row['preparation']
            and emission['slots'] == row['carrier'] and emission['namespace'] == carrier['namespace'] == namespace
            and emission['actual_parent'] == carrier['actual_parent'] == parent and group['template'] == carrier['template']
            and local['definition_source'] == group['definition_source']
            and local['class_file'] == carrier['raw_Classfile'] == local['templates'][-1]['class_file'],
            'The compiled carrier must belong to its exact class and namespace')
    exports = entry_points(carrier['slots'], local['slots'])
    output.mkdir(exist_ok=True)
    parts, inverses = [], []
    for slot in carrier['slots']:
        require(io.read(slot['emission']) == io.read(slot['canonical_emission']), 'Compiler outputs differ')
        text, proof = projector.project(io.checked(slot['assembly']).read_text('utf8'), slot)
        parts.append(text)
        inverses.append(dict(slot=slot['definition']['runtime_type_id'], source=slot['assembly'], proof=proof))
    body, imports = code_unit(parts, exports)
    code = output/'code-source-a'
    code.mkdir()
    asm = io.save(code/'definitions.asm', body)
    inverse = io.save(code/'Context-pass-inverses.json', dict(
        verified=True, pass_source=io.artifact(projector.__file__), definitions=inverses))
    metadata = dict(verified=True, actual_parent=parent, namespace=namespace, compiler_slots=row['carrier'])
    code_ref = io.save(code/'verification.json', dict(
        **metadata, original_emission=row['emission'], assembly=asm, exports=exports, imports=imports,
        Context_pass=inverse, original_PC_and_reference_maps_retained=True, Native_executed=False, full_game_ready=False))
    epoch, token = bank
    root = local['new_failure_root_spans'][0]
    result = render_support(support, context, sources, local, carrier, group['definition_source'],
                            epoch, token, root['symbol'])
    init = output/'support-source-a'
    init.mkdir()
    support_asm = io.save(init/'definition-support.asm', result.pop('assembly'))
    support_ref = io.save(init/'verification.json', dict(
        **metadata, assembly=support_asm, source=group['definition_source'], source_epoch=epoch,
        namespace_token=token, root_span=root, inputs=[io.artifact(__file__), io.artifact(support.__file__),
                                                      group['definition_source'], row['carrier']], **result))
    machine = output/'code-machine-a'
    machine.mkdir()
    units = []
    index = str(local['templates'][-1]['index'])
    for prefix, source in [('derived-hidden-original-Code-template', asm),
                           ('derived-Class-TYPE-static-init-literal-template', support_asm)]:
        role = prefix+index
        unit = assembler.compile_unit(dict(role=role, assembly=source), machine)
        check_unit(io, unit, role, source)
        units.append(unit)
    require(sorted(units[0]['exports']) == sorted(exports), 'Machine exports must match all original procedures')
    refs = [io.artifact(m.__file__) for m in (assembler, projector, projector.L, support)]
    refs += [io.artifact(__file__), code_ref, support_ref, row['emission'], asm, support_asm, inverse]
    refs.extend(u[k] for u in units for k in ('assembly', 'canonical_assembly', 'object', 'canonical_object'))
    machine_ref = io.save(machine/'verification.json', dict(
        **metadata, units=units, Code_Source=code_ref, support_Source=support_ref, complete_COFF_equal=True,
        assembler_runs=4, inputs=refs, Native_executed=False, full_game_ready=False))
    return dict(row, machine=machine_ref, Code=code_ref, support=support_ref), units


def assemble(io, context, assembler, batch_ref, emission_ref, output, *, progress=None):
    """Produce one code and one initialization unit per already verified flow group."""
    output = Path(output).resolve()
    require(output.is_relative_to(Path(__file__).resolve().parents[1]/'.boom') and not output.exists(),
            'Fresh ignored project output required')
    batch, emission = io.read(batch_ref), io.read(emission_ref)
    check_batch(context, batch, emission, batch_ref)
    bank, directory = definition_bank(io, context)
    inputs = [io.artifact(p) for p in (__file__, EMIT.__file__, assembler.__file__)]
    inputs += [batch_ref, emission_ref, emission['namespace'], directory, *emission['inputs']]
    for ref in inputs:
        io.checked(ref)
    output.mkdir(parents=True)
    groups, units = [], []
    for i, row in enumerate(emission['groups']):
        if progress:
            progress(i, row['family'])
        group, objects = assemble_group(io, context, row, output/str(i), assembler, bank)
        groups.append(group)
        units.extend(objects)
        inputs.extend(group[k] for k in ('machine', 'Code', 'support', 'carrier', 'emission', 'preparation'))
    require(len({u['role'] for u in units}) == len(units) == 2*len(groups), 'Duplicate or missing template object')
    symbols = [symbol for unit in units[::2] for symbol in unit['exports']]
    require(len(set(symbols)) == len(symbols), 'Two templates cannot publish the same method symbol')
    for ref in inputs:
        io.checked(ref)
    return io.save(output/'verification.json', dict(
        verified=True, namespace=emission['namespace'], actual_parent=context['actual_parent_ref'],
        groups=groups, units=units, emission=emission_ref, all_original_Code_CP_PC_preserved=True,
        all_paired_COFF_equal=True, actual_graph_installed=False, inputs=inputs, full_game_ready=False))
