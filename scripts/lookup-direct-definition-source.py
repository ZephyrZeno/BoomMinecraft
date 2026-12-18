"""Bind an observed hidden class to the exact unmodified server image that requested it."""
import importlib.util
from pathlib import Path
import struct


def _failure_decoder():
    spec = importlib.util.spec_from_file_location(
        'direct_class_failure', Path(__file__).with_name('class-failure-report.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


FAILURE = _failure_decoder()


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def check_request(request, row, raw, context):
    """Check the captured defineClass arguments without persisting oops in generated code."""
    hidden = row['hidden']
    data = request['source_byte_array']
    args = [request[name]['oop'] for name in ('loader_argument', 'lookup_class', 'name', 'source_byte_array')]
    args += [request['offset'], request['length'], request['protection_domain']['oop'],
             request['initialize'], request['definition_flags'], request['class_data']['oop']]
    require(request['verified'] and request['available'] and request['complete_original_arguments_observed']
            and request['after_unsupported_store'] and not request['guest_code_Context_and_data_written']
            and request['argv'] == args and bytes.fromhex(request['argv_hex']) == struct.pack('<10Q', *args)
            and args[0] == args[4] == args[6] == 0 and all(args[i] for i in (1, 2, 3, 9))
            and args[7:9] == [1, 10], 'Changed or incomplete hidden-class arguments')
    require((data['kind'], data['tag'], data['refs'], data['shift']) == (1, 264, 0, 0)
            and raw[:8] == bytes.fromhex('cafebabe00000041')
            and request['length'] == data['payload'] == hidden['array_size'] == hidden['length'] == len(raw)
            and hidden['source'] == request['classfile'] and hidden['offset'] == 0
            and hidden['lookup'] == request['lookup_class']['represented_type_id'] == 4925
            and hidden['flags'] == 10 and hidden['initialize'] == 1 and not hidden['exact_matches']
            and hidden['class_data'] and hidden['name_supplied'] and not hidden['loader']
            and not hidden['protection_domain'], 'Expected complete bytes for a missing bootstrap definition')
    fields = row['Context_fields']
    registers = bytes.fromhex(request['Context32_hex'])
    require(request['Context32_hex'] == row['Context32_hex'] and len(registers) == 32 and
            struct.unpack_from('<4I', registers) == (20, fields['pc'], fields['method'], fields['depth'])
            and row['instruction_pointer']['is_main']
            and request['actual_store_RVA'] == row['instruction_pointer']['RVA']
            and (context['kind'], context['PC'], context['UID']) == (20, fields['pc'], fields['method']),
            'Observed definition must explain the regular startup stop')


def _definition_context(io, regular, pair, plan, timeline, pe, row, pins):
    """Recover the deepest initializer failure when unwinding changed the last PC."""
    progress = regular['entry_progress']
    final = progress['main_context']
    fields = row['Context_fields']
    if (final['kind'], final['PC'], final['UID']) == (20, fields['pc'], fields['method']):
        return final
    inventory = pair.get('failure_inventory')
    require(inventory and inventory in pair['inputs'] and progress['process_context'] == final
            and final['kind'] == 20 and final['depth'] == 0 and pe['class_failures']['verified'],
            'A different terminal context requires matched class failure reports')
    snapshot = bytes.fromhex(timeline['exit_snapshot']['Context32_hex'])
    require(len(snapshot) == 32 and struct.unpack_from('<4I', snapshot) ==
            (20, final['PC'], final['UID'], 0), 'Trace exit differs from the recorded Main failure')
    candidates = io.read(inventory)['candidates']
    require(len(candidates) == pe['class_failures']['count'], 'Wrong class failure directory')
    pins.extend([inventory, io.artifact(FAILURE.__file__)])
    failures = []
    for folder, reports in ((regular['temporary_directory'], regular['reports']),
                            (plan['project'], pair['observed_reports'])):
        path = Path(folder) / FAILURE.FILE
        refs = [r for r in reports if Path(r['path']) == path]
        require(len(refs) == 1, 'Missing or duplicate failure report for this process')
        report = FAILURE.decode(io.checked(refs[0]).read_bytes(), candidates)
        require(not report['active'] and report['failed'] >= 2, 'Incomplete class initialization failures')
        pins.append(refs[0])
        failures.append(sorted(report['rows'], key=lambda r: r['depth']))
    rows, traced = failures
    require(rows == traced and all(r['kind'] == 20 for r in rows)
            and all(a['depth'] < b['depth'] for a, b in zip(rows, rows[1:]))
            and all(rows[0][k] == v for k, v in final.items())
            and rows[-1]['depth'] <= fields['depth'],
            'Inconsistent or ambiguous initializer failure chain')
    return rows[-1]


def collect(io, target, selected_pe, comparisons):
    """Require byte-identical reads from distinct processes and an ordinary startup control."""
    require(comparisons, 'Missing comparison with a regular launch')
    image, pe = io.read(target), io.read(selected_pe)
    require(image['verified'] and image['Original_Game_Main_call_preserved'] and not image['diagnostic_only']
            and image['server_argument'] == 'nogui' and image['inputs_before_after_equal']
            and pe['verified'] and pe['actual_build'] == target and pe['EXE'] == image['EXE']
            and pe['complete_named_relocation_closure'] and pe['namespace'] == image['namespace']
            and pe['server_argv']['argument'] == 'nogui', 'Expected the verified server image')
    namespace = io.read(image['namespace'])
    pins = [io.artifact(__file__), target, selected_pe, image['namespace'], image['EXE'], image['runtime']]
    captures, controls, processes = [], set(), set()
    first = None
    for ref in comparisons:
        pair = io.read(ref)
        regular, trace, plan = [io.read(pair[k]) for k in ('launch', 'observation', 'plan')]
        require(pair['verified'] and pair['same_startup_reports'] and not pair['differences']
                and regular['verified'] and regular['Native_executed'] and regular['natural_termination']
                and not regular['timed_out'] and not regular['account_or_token_files_read']
                and regular['input_artifacts_verified_before_and_after'] and regular['EXE'] == image['EXE']
                and pair['ordinary']['progress'] == regular['entry_progress'] == pair['observed']['progress']
                and not regular['entry_progress']['main_called'], 'Missing matching pre-main control')
        timeline, run, owner = [io.read(trace[k]) for k in ('timeline', 'execution', 'owned_process')]
        require(all(r['verified'] and r['actual_build'] == target and r['actual_PE'] == selected_pe
                    for r in (regular, trace, timeline)) and trace['namespace'] == image['namespace']
                and trace['one_new_diagnostic_process'] and not trace['account_files_read']
                and trace['owned_process'] == pair['owner'] and owner['created_by_this_tool']
                and owner['debug_only_this_process'] and owner['executable'] == plan['executable']
                and plan['executable']['digest'] == image['EXE']['digest']
                and plan['runtime']['digest'] == image['runtime']['digest']
                and all(r in plan['input_pins'] for r in (target, selected_pe, image['namespace'])),
                'Observation image or owner differs from the selected launch')
        require(run['owned_pid'] == owner['pid'] and run['owned_pid'] not in processes
                and not run['timed_out'] and run['exit_event_seen'] and not run['error']
                and run['exit_code'] == trace['exit_code'] == regular['process_exit'] == 70
                and not run['code_or_data_written'] and not run['Context_kind_or_Java_fields_written']
                and not timeline['code_or_Context_or_Java_fields_written']
                and timeline['all_observed_Context_kind_writes_retained']
                and trace['Context_writes'] == len(timeline['rows']) and timeline['rows'],
                'Independent read-only startup observation required')
        controls.add(regular['owned_PID'])
        processes.add(run['owned_pid'])
        row = timeline['rows'][-1]
        require(row['kind'] == row['actual_kind'] == 20 and row['in_hidden_pool']
                and not row.get('capture_error') and sum(r['kind'] == 20 for r in timeline['rows']) == 1
                and row['hidden']['templates'] == len(namespace['templates'])
                and row['hidden']['compared_index'] + 1 == len(namespace['templates']),
                'Expected one terminal request after searching the installed templates')
        capture = row['definition_request']
        request = io.read(capture)
        require(request['parent_build'] == target and request['parent_PE'] == selected_pe,
                'Foreign hidden-class request')
        raw = io.checked(request['classfile']).read_bytes()
        context = _definition_context(io, regular, pair, plan, timeline, pe, row, pins)
        check_request(request, row, raw, context)
        identity = (raw, request['name']['text'], request['class_data']['type_id'])
        if first is None:
            first = identity
            require(all(t['class_file']['digest'] != request['classfile']['digest']
                        for t in namespace['templates']), 'Template already installed')
        require(identity == first, 'Cannot combine different class requests')
        captures.append(capture)
        pins.extend([ref, pair['launch'], pair['observation'], pair['plan'], trace['timeline'],
                     trace['execution'], trace['owned_process'], capture, request['classfile']])
    require(controls.isdisjoint(processes), 'Regular and observed processes must be distinct')
    return captures, pins


def qualify(io, sources, route, target, selected_pe, comparisons):
    """Verify each sampled class against its original JDK methods and field layouts."""
    captures, pins = collect(io, target, selected_pe, comparisons)
    cls = io.read(captures[0])['classfile']
    raw = route.F.C.I.Source(io.checked(cls).read_bytes())
    family = route.family_for_raw(raw)
    require(raw.name == 'java/lang/invoke/LambdaForm$MH' and family in ('long', 'field'),
            'Expected an original MH long composition or an ordinary field getter')
    reader = route.FAMILIES[family]
    proofs = [reader.qualify(sources, target, ref) for ref in captures]
    for proof, capture in zip(proofs, captures, strict=True):
        require(proof['verified'] and proof['capture'] == capture and proof['parent_build'] == target
                and proof['class_file'] == io.read(capture)['classfile'] and proof['schema'] == reader.SCHEMA
                and proof['entry_shape'] == proofs[0]['entry_shape'], 'The original class failed source replay')
        pins.extend(proof['inputs'])
    pins.extend([io.artifact(route.__file__), io.artifact(reader.__file__)])
    for pin in pins:
        io.checked(pin)
    return dict(verified=True, family=family, proof=proofs[0], selected_target=target, selected_PE=selected_pe,
                observed_build=target, direct_observations=comparisons, observation_count=len(captures),
                inputs=pins, clean_class_bytes_claimed=False, compiled=False, linked=False, full_game_ready=False)


def definition(io, preflight, target, capture, family):
    """Replay the separate read-only runs against the selected executable before reservation."""
    proof = preflight['proof']
    require(family == preflight['family'] and family in ('long', 'field') and preflight['verified'] and proof['verified']
            and proof['parent_build'] == preflight['selected_target'] == preflight['observed_build'] == target
            and not preflight['clean_class_bytes_claimed'] and not preflight['compiled'] and not preflight['linked'],
            'Wrong image or already installed definition')
    captures, pins = collect(io, target, preflight['selected_PE'], preflight['direct_observations'])
    require(len(captures) == preflight['observation_count'] and captures[0] == capture == proof['capture']
            and io.read(capture)['classfile'] == proof['class_file']
            and all(pin in preflight['inputs'] for pin in pins), 'Observed class or source pins changed')
    return target
