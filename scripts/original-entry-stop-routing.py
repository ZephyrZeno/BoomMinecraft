"""Route original method stops from the process and main Context32 independently."""
import struct


def require(condition, message):
    if not condition:
        raise ValueError(message)


def _check_header(report):
    require(len(report) == 576 and struct.unpack_from('<II', report) == (0x52454D56, 14),
            'Expected a complete ABI 14 entry report')


def progress(report, heap, expected_argc):
    """Locate the original Main call even when the process has no source diagnostic."""
    _check_header(report)

    def word(offset):
        return struct.unpack_from('<I', report, offset)[0]

    def context(offset):
        return dict(zip(('kind', 'PC', 'UID', 'depth'), struct.unpack_from('<4I', report, offset)))

    # The three flags at 320..328 describe reference processing, independent
    # of the primordial thread's System initialization and game entry.
    flags = [word(i) for i in (76, 272, 276, 280, 512, 516, 544, 548, 552)]
    require(all(x in (0, 1) for x in flags) and flags == sorted(flags, reverse=True),
            'Invalid System or Main call order')
    _, phase1, called2, returned2, called3, returned3, initialized, called, returned = flags
    require(not called2 or word(288) == 1, 'Wrong VM level before System phase 2')
    phase2 = int(returned2 and word(284) == 0 and word(292) == 2)
    require(not called3 or (phase2 and word(520) == 2), 'Incomplete System phase 2')
    require(not returned3 or not word(528), 'Exceptional System phase 3 return')
    phase3 = int(returned3 and word(524) == 4 and word(540) == 0)
    game = context(560)
    if phase3:
        require(word(556) == expected_argc and game == context(296),
                'Game arguments or main-thread context differ')
        require(initialized == called and bool(returned) == (game['kind'] == 0)
                and (not returned or game['depth'] == 0), 'Invalid Main call or return')
    else:
        require(not any(report[544:]), 'Game entry before System initialization')

    # The heap snapshot captures the final process state. A worker failure
    # after Main may differ from the main thread's own recorded context.
    process = context(12)
    fields = ('kind', 'PC', 'UID', 'diagnostic', 'cleanup', 'native_error', 'exit_before_reports')
    require(heap['Main'] == flags[-3:] and
            [heap[k] for k in fields] == [word(i) for i in (12, 16, 20, 32, 64, 68, 80)],
            'Heap and entry reports disagree')
    return dict(System_stages=[phase1, phase2, phase3], Main_stages=flags[-3:],
                main_called=bool(called), main_returned=bool(returned),
                main_context=game if phase3 else None, process_context=process,
                full_game_ready=False)


def rows(report):
    """Decode a completed ABI 14 source stop with VM_ENTRY_MAIN_SOURCE_ROW enabled."""
    _check_header(report)
    kind, pc, uid, depth, state, first = struct.unpack_from('<6I', report, 12)
    main, dropped = struct.unpack_from('<II', report, 312)
    require(kind == 0xb001 and state == 2 and first and main and not dropped,
            'Missing, incomplete or dropped source diagnostic')
    return dict(main=main, first_process=first, distinct=main != first,
                context=dict(kind=kind, PC=pc, UID=uid, depth=depth))


def plan(report, observation, sources):
    """Bind both rows to their own original declarations, retaining one request per UID."""
    fields = rows(report)
    require(observation['verified'] and observation['natural_termination'] and not observation['timed_out']
            and observation['first_diagnostic_row'] == fields['first_process']
            and all(observation['original_Context'][k] == v for k, v in fields['context'].items()),
            'Process or context status differs from the observed execution')
    requests = {}
    require(sources.keys() == {fields['main'], fields['first_process']}, 'Incomplete source stop set')
    for scope in ('main', 'first_process'):
        row = fields[scope]
        source = sources[row]
        target, diagnostic = source['target'], source['diagnostic']
        require(source['verified'] and source['actual_execution'] == observation['execution']
                and source['actual_build'] == observation['actual_build']
                and source['actual_PE'] == observation['actual_PE']
                and source['original_Context'] == observation['original_Context'],
                'Diagnostic belongs to another execution')
        require(target and not target['already_selected_Code'] and diagnostic['row'] == row,
                'Expected an unresolved original method for this row')
        uid = target['UID']
        native = bool(target['access'] & 0x0100)
        require(len(diagnostic['DWORDs']) == 6
                and diagnostic['DWORDs'][:4] == [row, 2 if native else 1, target['ClassID'], uid]
                and diagnostic['canonical_symbol'] == 'boom_m' + str(uid), 'Different diagnostic target')
        require((target['Code_length'] is None and target['Code_SHA256'] is None) if native else
                (target['Code_length'] and target['Code_length'] > 0 and target['Code_SHA256']),
                'Inconsistent original method body')
        require(source['next_is_original_Java_Code_gap'] is (not native), 'Wrong method kind')
        request = requests.setdefault(uid, dict(target=target, rows=[], scopes=[],
                                                kind='native' if native else 'bytecode'))
        require(request['target'] == target, 'Conflicting declarations for one method')
        if row not in request['rows']:
            request['rows'].append(row)
        request['scopes'].append(scope)
    return dict(verified=True, **fields, requests=list(requests.values()), execution=observation['execution'],
                caller_inferred=False, full_game_ready=False)
