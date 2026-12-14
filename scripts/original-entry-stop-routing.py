"""Route original method stops from the process and main Context32 independently."""
import struct


def require(condition, message):
    if not condition:
        raise ValueError(message)


def rows(report):
    """Decode a completed ABI 14 source stop with VM_ENTRY_MAIN_SOURCE_ROW enabled."""
    require(len(report) == 576 and struct.unpack_from('<II', report) == (0x52454D56, 14),
            'Expected a complete ABI 14 entry report')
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
