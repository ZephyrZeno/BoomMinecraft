"""Reconcile original receiver targets with new Code and the current diagnostic table.

Rows for previously observed targets keep their numbers. Missing targets receive
an explicit stop and an exact compiler request. Neither operation supplies Code.
"""
import hashlib
import importlib.util
from pathlib import Path
import re


def _load(name):
    path = Path(__file__).with_name(name + '.py')
    spec = importlib.util.spec_from_file_location('batch_' + name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


REUSE = _load('original-diagnostic-reuse-source')
RETIRE = _load('original-stop-retirement-checks')
require = REUSE.require


def _digest(text):
    return hashlib.sha256(text.encode('utf8')).hexdigest()


def requests(rows, targets, selected, exports):
    """Recover a deterministic request per pending UID, including retained stops."""
    require(rows and len(set(targets)) == len(targets) == len(rows)
            and all(type(uid) is int and uid >= 0 for uid in targets),
            'Unique original dispatch targets required')
    pending = {}
    for row in rows:
        method = row['method']
        uid, cid = method['id'], row['class_id']
        require(type(uid) is int and uid in targets and uid not in pending
                and type(cid) is int and cid >= 0 and row['symbol'] == f'boom_m{uid}',
                'Missing, duplicated or mislabeled dispatch target')
        require(row['kind'] == 'unselected_method' and row['category'] == 1
                and method['assembly_emitted'] is True and method['stage'] == 'assembly_emitted_unlinked'
                and method['name'] not in ('<init>', '<clinit>') and row.get('binding') is None,
                'Expected unselected ordinary original method Code')
        require(str(uid) not in selected and row['symbol'] not in exports
                and row['symbol'] + '_body' not in exports, 'Selected Code cannot become a stop')
        require(all(isinstance(d, str) and re.fullmatch('[0-9a-f]{64}', d)
                    for d in (row['source_sha256'], method['code_sha256'])), 'Incomplete original identity')
        pending[uid] = dict(class_id=cid, method_id=uid, class_sha256=row['source_sha256'],
                            code_sha256=method['code_sha256'], name=method['name'],
                            descriptor=method['descriptor'])
    return [pending[uid] for uid in sorted(pending)]


def project(before, retired, retirement, code_exports, selection, dispatch, qualification):
    """Bind a verified pending-method inventory to the exact post-retirement assembly."""
    require(dispatch['verified'] and dispatch['complete_cached_data_replay']
            and not dispatch['receiver_pruning'] and qualification['diagnostic_only']
            and not qualification['dispatch_rows_pruned'] and qualification['provided_methods_added'] == 0,
            'Qualified original receiver tables and pending methods required')
    targets = dispatch['unselected_target_UIDs']
    computed = [r['UID'] for r in dispatch['target_Code_selection'] if not r['original_Code_selected']]
    require(sorted(computed) == sorted(targets), 'Pending receiver inventory differs')
    facts = qualification['rows']
    todo = requests(facts, targets, selection['selected_methods'],
                    set(code_exports) | set(selection['selected_function_sha256']))
    base = RETIRE.qualify(RETIRE.ORDINARY_BANK, before, retired, retirement, code_exports)
    split = REUSE.split(retired, facts)
    fresh = split['new_records']
    require(fresh, 'This transition requires new pending entries')
    addition = REUSE.M.append(retired, fresh)
    result = addition['assembly']
    require(addition['whole_Source_inverse'] and addition['all_previous_procedures_exact']
            and not addition['provided_methods_added'], 'Pending append changed prior Code')
    check = dict(role=base['role'], before=base['before'], retired=base['after'], after=_digest(result),
                 removed=base['removed'], added=sorted(r['symbol'] for r in fresh),
                 retained=split['retained_entries'], rows=addition['rows'], requests=todo,
                 old_row_count=addition['previous_row_count'], new_row_count=addition['new_row_count'],
                 provided_methods_added=0, diagnostic_only=True, full_game_ready=False)
    return result, check


def verify_procedures(check, role, before, after, previous, current):
    """Use the same checks at assembly time, including constructors and unchanged banks."""
    if 'added' not in check:
        return RETIRE.verify_procedures(check, role, before, after, previous, current)
    require(role == check['role'] == RETIRE.ORDINARY_BANK and check['before'] == _digest(before)
            and check['after'] == _digest(after), 'Pending transition does not cover assembler inputs')
    removed, added = set(check['removed']), set(check['added'])
    require(removed and added and previous.keys() - current.keys() == removed
            and current.keys() - previous.keys() == added
            and all(previous[name] == current[name] for name in previous.keys() & current.keys()),
            'Unqualified change to original diagnostic procedures')
    return removed | added
