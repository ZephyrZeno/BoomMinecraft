"""Resolve an original method batch after its callback trace records are assembled.

A factory and the original callers can be assembled before the generated
classes have a trace entry. Use the final runtime objects when looking up
existing imports, including tables that moved during class installation.
"""


def _require(value, reason):
    if not value:
        raise ValueError(reason)


def _unique(items, label):
    values = set(items)
    _require(len(values) == len(items), 'Duplicate ' + label)
    return values


def _paired(unit):
    _require(unit['complete_COFF_equal'] and unit['object'] != unit['canonical_object']
             and unit['object']['path'] != unit['canonical_object']['path'],
             'Independent object pair required')


def resolve(machine, traces, generated, replacements, physical, runtime_exports, symbols):
    """Check real object exports and return a new admission without changing the input receipts."""
    _require(machine['verified'] and not machine['all_imports_resolved']
             and traces['verified'] and traces['complete_candidate_imports']
             and traces['actual_parent'] == machine['actual_build']
             and traces['actual_PE'] == machine['actual_PE']
             and not any(p['linked'] or p['executed'] for p in (machine, traces)),
             'Expected matching unlinked machine and trace projections')
    _require(generated and all(type(uid) is int and uid >= 0 for uid in generated),
             'Generated method identities required')
    missing = {'boom_trace_method' + str(uid) for uid in _unique(generated, 'generated method')}
    _require(_unique(machine['absent_imports'], 'missing import') == missing
             and _unique(traces['added'], 'trace entry') == missing
             and traces['generated_rows'] == len(missing) and len(traces['units']) == 1,
             'Only the declared generated trace entries may be resolved here')
    installed = {ref['path']: ref for ref in physical}
    _require(len(installed) == len(physical), 'Repeated installed object')
    changed = {}
    outputs = set()
    for unit in replacements:
        _paired(unit)
        old, new = unit['previous'], unit['object']
        _require(old and installed.get(old['path']) == old and old['path'] not in changed
                 and new['path'] not in installed and new['path'] not in outputs,
                 'Replacement must have a unique installed predecessor and new output')
        changed[old['path']] = new
        outputs.add(new['path'])
    trace = traces['units'][0]
    _paired(trace)
    _require(trace['role'] == 'contiguous-frames'
             and changed.get(trace['previous']['path']) == trace['object'],
             'Final frame object differs from trace projection')

    supplied, dependencies = set(), set()
    for unit in machine['units']:
        _paired(unit)
        obj = unit['object']
        _require(obj['path'] not in installed and obj['path'] not in outputs,
                 'Candidate object conflicts with existing input')
        outputs.add(obj['path'])
        exports, imports = symbols(obj)
        _require(exports and supplied.isdisjoint(exports), 'Repeated or empty candidate exports')
        supplied.update(exports)
        dependencies.update(imports)
    dependencies -= supplied
    existing = machine['extra_owners']
    external = _unique(machine['runtime_imports'], 'runtime import')
    _require(supplied == _unique(machine['exports'], 'method export')
             and dependencies == _unique(machine['imports'], 'method import')
             and dependencies == set(existing) | external | missing
             and len(dependencies) == len(existing) + len(external) + len(missing)
             and external <= runtime_exports, 'Inconsistent physical callback imports')

    # Resolve each large owner once. A changed table must keep its prior exports.
    required = {}
    for name, owner in existing.items():
        _require(installed.get(owner['path']) == owner, 'Unknown original object owner')
        required.setdefault(owner['path'], set()).add(name)
    required.setdefault(trace['previous']['path'], set())
    owners = {}
    for path, names in required.items():
        old = installed[path]
        new = changed.get(path, old)
        before = symbols(old)[0]
        after = symbols(new)[0] if new != old else before
        _require(names <= before and before <= after and missing.isdisjoint(before),
                 'A required owner changed or already supplied a missing trace')
        expected = names
        if new == trace['object']:
            _require(after - before == missing, 'Unexpected frame export changes')
            expected = names | missing
        _require(after & dependencies == expected, 'Ambiguous dependency or wrong frame provider')
        owners.update(dict.fromkeys(expected, new))
    _require(set(owners) == dependencies - external, 'Incomplete resolved owner set')
    return dict(machine, all_imports_resolved=True, absent_imports=[], extra_owners=owners,
                resolved_trace_imports=sorted(missing), trace_object=trace['object'])
