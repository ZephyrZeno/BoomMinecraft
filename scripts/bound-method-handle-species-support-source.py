"""Generate candidate assembly for a named, source-verified BMH Species.

All identity changes are proposals against one immutable parent. The current
image, definition service, method registries and managed roots stay untouched.
"""
import importlib.util
import json
from pathlib import Path
import re

spec = importlib.util.spec_from_file_location('species_emit', Path(__file__).with_name('emit-bound-method-handle-species.py'))
E = importlib.util.module_from_spec(spec)
spec.loader.exec_module(E)
N, need = E.N, E.need
S = E.load('named-generated-class-support-source')
M = E.load('named-generated-inherited-field-source')
T = E.load('named-generated-stack-trace-source')


def signature_assembly(raw, record, emission, sites, canonical, pool_text):
    typ = record['type_id']
    epoch, token = canonical['source_epoch'], canonical['namespace_token']
    ids = canonical['canonical_type_ids']
    need(canonical['type_capacity'] == typ and
         len(re.findall(r'(?m)^boom_mhn_invoke_exact_pool DWORD 1162233933,1,160,32\n'
                        r' QWORD OFFSET [^\n]+\n DWORD [^\n]+\n QWORD ' + f'{epoch},{token}$', pool_text)) == 1,
         'Mismatched original invokeExact and basic signature pools')
    bindings = {b['constant']: b for b in emission['bindings'] if b['kind'] == 'SignaturePolymorphic'}
    uses = E.call_sites(raw)
    expected = {i for i in uses if raw.member(i)['name'] == 'invokeBasic'}
    need(set(bindings) == expected == {s['constant'] for s in sites} and len(expected) == len(sites) == 6,
         'All source invokeBasic sites required exactly once')
    out = ['option casemap:none\nEXTERN boom_mhn_invoke_exact_pool:BYTE\nEXTERN boom_mhn_invoke_exact_external:PROC\n']
    for site in sites:
        cp = site['constant']
        binding = bindings[cp]
        member = raw.member(cp)
        args = E.basic_types(member['descriptor'], ids)
        label = f'boom_species_basic_{typ}_{cp}'
        need(member['owner'] == E.HANDLE and not member['interface'] and
             site == json.loads(N.A.checked(binding['source_proof']).read_bytes()) and
             label == binding['label'] == site['label'] and site['mode'] == 2 and
             site['class_file'] == record['class_file'] and site['template_key'] == emission['template_key'] and
             site['caller_type_id'] == typ and site['declaration_uid'] == binding['declaration_uid'] and
             site['invocation_descriptor'] == member['descriptor'] and site['uses'] == uses[cp] and
             site['user_parameter_type_ids'] == args and site['return_type_id'] == ids['Object'] and
             all(u['opcode'] == site['source_opcode'] == 0xb6 and
                 emission['methods'][u['ordinal']]['assembly'].count('call ' + label + '\n') == 1 for u in uses[cp]),
             'Carrier, caller, descriptor or original call changed')
        # MHSI64 stores user arguments only. The receiver occupies argv[0].
        out.append(f'''.const
ALIGN 8
{label}_types DWORD {','.join(map(str, args))}
ALIGN 8
{label}_site DWORD 04953484Dh,1,64,2
 DWORD {len(args)},{ids['Object']},{typ},{cp}
 QWORD OFFSET {label}_types
 QWORD {epoch},{token},0
.code
PUBLIC {label}
{label} PROC FRAME
 .endprolog
 lea r8,{label}_site
 lea r9,boom_mhn_invoke_exact_pool
 jmp boom_mhn_invoke_exact_external
{label} ENDP
''')
    return ''.join(out) + 'END\n'


def field_plans(record, current, ranges):
    """Apply each receiver offset only to the corresponding declared FieldID."""
    typ = record['type_id']
    parent = record['parent_layout']
    need(parent['class'] == record['class_mirror']['superclass'] and
         record['compact_layout'] == N.subclass_layout(typ, record['fields'], parent),
         'Source-bound ABI 2 parent and child required')
    directory = ranges.split('boom_java_unsafe_field_ranges LABEL DWORD\n')
    need(len(directory) == 2, 'Unique Unsafe range directory required')
    lines = directory[1].splitlines()
    edit = M.R.Edit(current)
    old = {(f['member']['owner'], f['member']['index']): f for f in parent['fields']}
    changed = []
    inherited = [f for f in record['compact_layout']['fields'] if f['member']['owner'] != typ]
    need(inherited == record['inherited_fields'] and len(inherited) == len(old),
         'Incomplete inherited field inventory')
    for f in inherited:
        owner, index = f['member']['owner'], f['member']['index']
        match = re.fullmatch(r' DWORD (\d+),(\d+)', lines[owner])
        need(match and index < int(match[2]), 'Field outside original declared range')
        fid = int(match[1]) + index
        before = old.pop((owner, index))
        need(before['member'] == f['member'] and (not f['reference'] or before['offset'] == f['offset']),
             'Inherited reference prefix changed')
        count = M.extend_receiver(edit, fid, typ, f, [(parent['class'], before['offset'])])
        changed.append(dict(field_id=fid, owner=owner, ordinal=index, parent_offset=before['offset'],
                            child_offset=f['offset'], old_receivers=count, new_receivers=count + 1))
    need(not old and len(changed) == len({f['field_id'] for f in changed}), 'Inherited alias or missing field')
    out = ['option casemap:none\nEXTERN boom_field_address:PROC\nEXTERN boom_runtime_type_map:BYTE\n']
    own = {f['member']['index']: f for f in record['compact_layout']['fields'] if f['member']['owner'] == typ}
    for field in record['own_instance_fields']:
        fid = field['id']
        slot = own.pop(field['index'])
        need(all(slot[k] == field[k] for k in ('offset', 'storage_bytes', 'reference')) and
             field['class_id'] == typ and not field['access'] & 8, 'Declared field mapping differs')
        out.append(f'''.const
ALIGN 8
PUBLIC boom_batch_field_record{fid}
boom_batch_field_record{fid} DWORD 0464D4150h,1,1,{field['storage_bytes']},{int(field['reference'])},0
 QWORD OFFSET boom_batch_field_rows{fid}
boom_batch_field_rows{fid} LABEL DWORD
 DWORD {typ},{field['offset']}
.code
PUBLIC boom_field_map{fid}
boom_field_map{fid} PROC
 lea r8,boom_batch_field_record{fid}
 lea r9,boom_runtime_type_map
 jmp boom_field_address
boom_field_map{fid} ENDP
''')
    need(not own, 'Not every declared instance field has an address map')
    return edit.plan(receivers=changed, appended_type=typ), ''.join(out) + 'END\n'


def trace_plan(record, unit):
    edit = M.R.Edit(unit)
    count = len(re.findall(r'(?m)^boom_trace_method\d+ DWORD', edit.text))
    methods = record['methods']
    typ = record['type_id']
    first = methods[0]['id']
    need([m['id'] for m in methods] == list(range(first, first + len(methods))) and
         f'\nboom_trace_method{first - 1} DWORD {first - 1},' in edit.text and
         all(f'\nboom_trace_method{m["id"]} DWORD ' not in edit.text for m in methods),
         'New disjoint contiguous trace method tail required')
    anchor = '.data\nALIGN 8\nPUBLIC boom_trace_pool\n'
    rows = ''.join(f'PUBLIC boom_trace_method{m["id"]}\nboom_trace_method{m["id"]} DWORD {m["id"]},{m["frame_flags"]}\n'
                   f' QWORD OFFSET boom_t{typ}\n DWORD {m["code_length"]},{typ}\n QWORD 0\n' for m in methods)
    edit.replace(anchor, rows + anchor, 'Visible generated Species frames')
    edit.replace(f' DWORD {count},0\n QWORD OFFSET boom_trace_methods,0,0',
                 f' DWORD {count+len(methods)},0\n QWORD OFFSET boom_trace_methods,0,0', 'Trace frame count')
    edit.externs({f'boom_t{typ}'})
    return edit.plan(original_rows=count, appended_rows=methods)


def project(io, context, translation, output):
    output = Path(output).resolve()
    need(output.is_relative_to(E.ROOT/'.boom') and not output.exists(), 'Fresh build output required')
    source = io.read(translation)
    need(source['verified'] and source['actual_parent'] == context['actual_parent_ref'] and
         source['actual_PE'] == context['current_PE'] and source['previous_namespace'] == context['namespace_ref'] and
         source['capture'] == context['current_generated_definition_request'], 'Current actual Species intake required')
    for ref in source['inputs']:
        io.checked(ref)
    original = io.read(source['original_inventory'])
    template, emission, plan = (io.read(source[k]) for k in ('template', 'emission', 'links'))
    units = context['units']
    ranges = units['Unsafe-field-class-ranges']['assembly']
    exact = units['mhn-exact-site-and-intrinsic-signature-data']['assembly']
    classes_ref = context['prefix']['base']['source_classes']
    refs = dict(actual_parent=source['actual_parent'], actual_PE=source['actual_PE'], previous_namespace=source['previous_namespace'],
                compiler_template=source['template'], compiler_emission=source['emission'], compiler_reservation=source['reservation'],
                compiler_links=source['links'], compiler_proof=translation, current_request=source['capture'],
                lookup_definition=source['definition_source'], original_classes=classes_ref,
                parent_layouts=source['original_inventory'], current_Unsafe_field_ranges=ranges)
    classes = [json.loads(line) for line in io.checked(classes_ref).open(encoding='utf8')]
    namespace = N.reserve(context['namespace'], template, emission, io.read(source['capture']), None,
                          plan['original_types'], original['parent_layout'], classes, source_refs=refs)
    del classes
    record, = namespace['named_additions']
    typ = record['type_id']
    need(record['compact_layout'] == io.read(source['metadata'])['layout'] and
         not record['pending_provider_methods'], 'Named record differs from actual compiler layout')
    raw = N.I.Source(io.checked(record['class_file']).read_bytes())
    support, model = S.render(namespace, emission, root_symbol=f'boom_species_roots{typ}')
    basic = signature_assembly(raw, record, emission, source['basic_sites'], source['canonical_types'],
                               io.checked(exact).read_text('utf8'))
    inherited, own = field_plans(record, units['original-inherited-field-maps'], io.checked(ranges).read_text('utf8'))
    out = [dict(role='named-species-Code', assembly=source['assembly'])]
    for role, text in [('support', support), ('invokeBasic', basic), ('declared-maps', own)]:
        out.append(dict(role='named-species-' + role, assembly=io.save(output/(role + '.asm'), text)))

    def save_plan(edit):
        need(edit['exact_complete_source_inverse'], 'Missing exact source inverse')
        edit['assembly'] = io.save(output/(edit['role'] + '.asm'), edit.pop('text'))
        out.append(edit)
        return edit

    save_plan(inherited)
    traces = save_plan(trace_plan(record, units['contiguous-frames']))
    frames, records = T.project(namespace, units['StackTraceElement-original-frame-ROM'], traces)
    save_plan(frames)
    need([r['uid'] for r in records] == emission['definition']['methods'], 'Incomplete Java stack frames')
    # The compiler reservation is reproducible from the previous namespace and
    # the one new record. Do not duplicate the full parent tree for a proposal.
    candidate = io.save(output/'append.json', dict(previous_namespace=source['previous_namespace'],
        record=record, capacities={k: namespace[k] for k in ('type_capacity', 'method_capacity', 'field_capacity',
            'new_HCD_slots', 'new_HCD_templates', 'runtime_rows', 'name_units')}, runtime_admission_complete=False))
    inputs = [translation, exact, ranges, candidate, *[p['assembly'] for p in out],
              *(p['original_assembly'] for p in out if 'original_assembly' in p),
              *(io.artifact(m.__file__) for m in (S, M, M.R, T, T.S, T.F, N.F)), io.artifact(__file__)]
    for ref in inputs:
        io.checked(ref)
    return io.save(output/'verification.json', dict(verified=True, actual_parent=source['actual_parent'],
        translation=translation, append=candidate, units=out, support=model, frame_records=records,
        inputs=inputs, managed_roots_registered=False, actual_graph_installed=False,
        runtime_admission_complete=False, full_game_ready=False))
