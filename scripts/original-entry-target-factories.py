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
    labels, identities, bindings = set(), set(), {}
    for record in records:
        plan = record['contract']
        host, cp = plan['host'], plan['constant']
        label = f"boom_batch_call_{host['class_id']}_{cp}_186"
        require(plan['binding_label'] == label and label not in labels and label in exports,
                'Absent or repeated factory entry')
        labels.add(label)
        blob = F.M.A.checked(record['class_file']).read_bytes()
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
