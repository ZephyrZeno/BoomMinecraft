"""Admit the selected caller of a shared entry factory and expand its target."""
from pathlib import Path
import importlib.util


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


BASE = _load('original-bound-lambda-batch')
F = _load('normal-lambda-entry-target-runtime')
require = F.require
PROTOCOL = BASE.PROTOCOL


def caller(plan, binding, methods):
    selected = None
    for row in F.instructions(plan):
        uid = row['method']
        if uid in methods:
            expected = dict(class_id=plan['host']['class_id'], name=row['name'], descriptor=row['descriptor'],
                            source_sha256=plan['host']['origin']['sha256'], code_sha256=row['code_sha256'])
            require(expected == methods[uid], 'Shared caller Code changed')
        if uid == binding['caller_method']:
            selected = row
    require(selected is not None, 'Binding does not belong to this original constant')
    return selected


def qualify(sources, row, methods):
    return BASE.qualify(sources, row, methods, profile=F, caller_for_binding=caller)


class Expansion(BASE.Expansion):
    """Keep every original frontier and never install a proposed provider."""
    qualify = staticmethod(qualify)

    def proposal(self):
        proposal = super().proposal()
        for factory in proposal['factories'].values():
            caller(factory['contract'], factory['frontier']['binding'], self.last['methods'])
        return proposal


def call_bindings(sources, selection, methods, records, unit):
    """Match each replayed invokedynamic PC to an assembled lambda factory.

    Multiple callers can share one CP entry. Keep the complete source contract
    while requiring exactly the occurrences in the methods being replayed.
    """
    require(records and unit and unit['complete_COFF_equal'] is True,
            'Factory records and paired assembly required')
    exports = set(unit['exports'])
    replayed = {m['UID']: m for m in methods}
    require(len(exports) == len(unit['exports']) and len(replayed) == len(methods),
            'Repeated factory export or caller')
    mixed = any(r['contract'].get('implementation', {}).get('reference_kind') == 9 for r in records)
    captured = None
    labels, identities, bindings = set(), set(), {}
    for record in records:
        plan = record['contract']
        host, cp = plan['host'], plan['constant']
        label = f"boom_batch_call_{host['class_id']}_{cp}_186"
        require(plan['binding_label'] == label and label not in labels and label in exports,
                'Absent or repeated factory entry')
        labels.add(label)
        blob = F.M.A.checked(record['class_file']).read_bytes()
        # Static and private comparators can be created by a Class initializer.
        # Replay the same caller entry and failure storage used by their writer.
        comparator = (plan.get('interface', {}).get('name') == 'java/util/Comparator'
                      and plan.get('implementation', {}).get('reference_kind') in (6, 7))
        if mixed or comparator or 'function_declarations' in plan or plan.get('rule') == F.M.PRIVATE.F.RULE:
            if captured is None:
                captured = _load('original-captured-factories')
            callers = captured.replay_factory(sources, selection, record, blob, unit)
        else:
            callers = F.selected_callers(sources, plan, selection)
            require(blob == F.generated_class(plan), 'Different generated factory class')
            F.PROFILE.record_semantics(record, blob)
            F.M.selected_member(plan['implementation_member'], selection)
        for m in record['methods']:
            uid = m['id']
            require(uid not in identities and f'boom_m{uid}' in exports and f'boom_m{uid}_body' in exports,
                    'Missing or repeated generated method')
            identities.add(uid)
        used = False
        for row in callers:
            op = row['source_instruction']
            uid = op['method']
            if uid not in replayed:
                continue
            method = replayed[uid]
            key = uid, op['pc']
            require(row['selected_original'] and key not in bindings
                    and (method['Class'], method['Class_SHA256'], method['Code_SHA256'])
                    == (host['class_id'], host['origin']['sha256'], op['code_sha256']),
                    'Different or repeated original factory occurrence')
            bindings[key] = dict(label=label, kind='invokedynamic', caller_class=host['class_id'],
                                 caller_method=uid, constant=cp, opcode=186, resolved_method=None,
                                 descriptor=plan['factory_descriptor'], implemented=False, protocol=PROTOCOL)
            used = True
        require(used, 'Factory without a replayed caller')
    return bindings


def resolve(sources, selection, delta, frontiers, methods, records, unit):
    """Replace new diagnostics only after matching every caller to a paired factory."""
    bindings = call_bindings(sources, selection, methods, records, unit)
    labels = {b['label'] for b in bindings.values()}
    pending = selection['unprovided_diagnostic_symbols']
    new = delta['new_diagnostic_symbols']
    require(labels and labels <= set(new) and all(pending.count(k) == new.count(k) == 1 for k in labels)
            and labels.isdisjoint(selection['selected_function_sha256']),
            'Expected distinct newly requested factory imports')
    rows = [r for r in frontiers['new_rows'] if r['symbol'] in labels]
    require(len(rows) == len(labels) and {r['symbol'] for r in rows} == labels,
            'Incomplete factory frontier')
    for row in rows:
        binding = row['binding']
        caller = selection['selected_methods'].get(str(binding['caller_method']))
        require(binding in bindings.values() and row['symbol'] == binding['label']
                and row['kind'] == 'invokedynamic' and binding['caller_method'] in delta['new_method_ids']
                and caller and row['class_id'] == binding['caller_class'] == caller['class_id']
                and row['source_sha256'] == caller['source_sha256'],
                'Original caller differs from the pending factory')
    updated = dict(frontiers)
    for key in ('rows', 'new_rows', 'retained_native_declarations'):
        removed = [r for r in frontiers[key] if r['symbol'] in labels]
        require(len(removed) == len(rows) and all(r in removed for r in rows),
                'Missing or altered factory diagnostic')
        updated[key] = [r for r in frontiers[key] if r['symbol'] not in labels]
    remaining = [k for k in pending if k not in labels]
    return dict(selection, unprovided_diagnostic_symbols=remaining), updated, bindings
