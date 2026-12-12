"""Compact offline build views without changing the authoritative object graph.

Source producers usually need artifact identities and models, not every COFF
symbol string or the original bytecode selection. Keep those large authoritative
receipts pinned and available, while omitting only explicit symbol lists from
the build view. Original Code, metadata models and runtime files are untouched.
"""
from pathlib import Path
import copy


SCHEMA = 'boom-assembly-build-context-view-v1'
HEAVY_CONTEXT_KEYS = frozenset({
    'state', 'build', 'objects', 'units', 'components', 'hand', 'namespace',
    'master', 'old', 'prefix', 'summary', 'metadata', 'selection'})
SYMBOL_KEYS = frozenset({'exports', 'imports'})


class SymbolUnit(dict):
    """Resolve omitted symbol lists on access, including get()/membership tests."""
    def __init__(self, unit, resolve):
        super().__init__(unit)
        self._resolve = resolve
        self._symbols_loaded = False

    def _ensure(self, key):
        if key not in SYMBOL_KEYS or self._symbols_loaded:
            return
        original = self._resolve()
        require(original['object'] == dict.__getitem__(self, 'object'),
                'Symbol lists belong to another actual object')
        for name in SYMBOL_KEYS:
            if name in original:
                dict.__setitem__(self, name, original[name])
        self._symbols_loaded = True

    def __getitem__(self, key):
        self._ensure(key)
        return dict.__getitem__(self, key)

    def get(self, key, default=None):
        self._ensure(key)
        return dict.get(self, key, default)

    def __contains__(self, key):
        self._ensure(key)
        return dict.__contains__(self, key)


def require(value, message):
    if not value:
        raise ValueError(message)


def unit_view(unit, *, retain_new_symbols=False):
    """Keep every non-symbol field; new Code may need its export declaration."""
    require(isinstance(unit, dict) and isinstance(unit.get('role'), str),
            'A named assembly component is required')
    require(isinstance(unit.get('object'), dict), 'Pinned object identity required')
    keep = retain_new_symbols and not unit.get('previous')
    result = copy.deepcopy({key: value for key, value in unit.items()
                            if keep or key not in SYMBOL_KEYS})
    require(all(result[key] == value for key, value in unit.items()
                if key not in SYMBOL_KEYS), 'Non-symbol component fields changed')
    return result


def document_view(document, *, retain_new_symbols=False):
    require(isinstance(document, dict) and document.get('verified') is True,
            'Verified input receipt required')
    result = {key: value for key, value in document.items()
              if key not in ('units', 'new_units', 'changed_units')}
    for key in ('units', 'new_units', 'changed_units'):
        if key not in document:
            continue
        source = document[key]
        if isinstance(source, list):
            result[key] = [unit_view(unit, retain_new_symbols=retain_new_symbols)
                           for unit in source]
        else:
            require(isinstance(source, dict), 'List or named component map required')
            result[key] = {role: unit_view(unit, retain_new_symbols=retain_new_symbols)
                           for role, unit in source.items()}
    return result


def prepare(io, context, output):
    output = Path(output)
    require(not output.exists(), 'Fresh build-view output required')
    require(context['state']['verified'] is True and context['state']['pushed'] is True,
            'A verified published development state is required')
    require(context['old_ref'] == context['master_ref'] == context['namespace_ref'],
            'Preparation must start from an actual namespace')
    state = context['state']
    originals = dict(build=state['current_actual_build'],
                     owners=state['current_source_owners'],
                     components=state['current_actual_components'])
    require(context['actual_parent_ref'] == originals['build'],
            'Current build authority differs')
    full = {key: io.read(ref) for key, ref in originals.items()}
    require(full['build'] == context['build'] and
            full['owners']['units'] == context['units'] and
            full['components'] == context['components'],
            'Every compact view must derive from its exact authoritative receipt')
    compact = {key: document_view(value, retain_new_symbols=(key == 'build'))
               for key, value in full.items()}
    refs = {key: io.save(output/(key+'.json'), value)
            for key, value in compact.items()}
    fields = {key: value for key, value in context.items()
              if key not in HEAVY_CONTEXT_KEYS}
    inputs = [io.artifact(__file__), context['state_ref'], context['namespace_ref'],
              *originals.values(), *refs.values()]
    for ref in inputs:
        io.checked(ref)
    return io.save(output/'verification.json', dict(
        verified=True, schema=SCHEMA, fields=fields, originals=originals,
        compact=refs, source_selection=state['source_closure'],
        all_non_symbol_component_fields_exact=True,
        selection_is_explicitly_optional=True, actual_authority_unchanged=True,
        runtime_files_changed=False, inputs=inputs))


def load_context(io, reference, *, include_selection=False):
    view = io.read(reference)
    require(view.get('verified') is True and view.get('schema') == SCHEMA and
            view.get('all_non_symbol_component_fields_exact') is True,
            'Verified current build-view schema required')
    for ref in view['inputs']:
        io.checked(ref)
    result = dict(view['fields'])
    state = io.read(result['state_ref'])
    require(state['verified'] is True and state['pushed'] is True and
            state['current_actual_build'] == view['originals']['build'] and
            state['current_source_owners'] == view['originals']['owners'] and
            state['current_actual_components'] == view['originals']['components'],
            'Compact view belongs to another authoritative state')
    build, owners, components = (io.read(view['compact'][key])
                                 for key in ('build', 'owners', 'components'))
    namespace = io.read(result['namespace_ref'])
    hand = io.read(state['current_hand_view'])
    prefix = io.read(namespace['base_prefix'])
    summary = io.read(prefix['base']['batch_summary'])
    require(build['namespace'] == components['namespace'] == result['namespace_ref'] and
            len(build['objects']) == state['linked_objects'] and
            len(owners['units']) == state['source_owners'] and
            len(components['units']) == state['overlay_components'] and
            all(build['objects'].count(unit['object']) == 1
                for unit in owners['units'].values()),
            'Complete actual object ownership must remain unchanged')
    require(hand['actual_build'] == result['actual_parent_ref'] and
            hand['current_original_Source'] == view['source_selection'],
            'Current handoff and original selection identity differ')
    original_owners = None

    def resolve(role):
        nonlocal original_owners
        if original_owners is None:
            original_owners = io.read(view['originals']['owners'])['units']
        return original_owners[role]

    units = {role: SymbolUnit(unit, lambda role=role: resolve(role))
             for role, unit in owners['units'].items()}
    components['units'] = [SymbolUnit(unit, lambda role=unit['role']: resolve(role))
                           for unit in components['units']]
    if 'changed_units' in build:
        build['changed_units'] = [SymbolUnit(unit, lambda role=unit['role']: resolve(role))
                                  for unit in build['changed_units']]
    result.update(state=state, build=build, objects=build['objects'],
                  units=units, components=components, hand=hand,
                  namespace=namespace, old=namespace, master=namespace,
                  prefix=prefix, summary=summary,
                  metadata=dict(units=list(units.values()),
                                actual_build=result['actual_parent_ref'],
                                namespace=result['namespace_ref']),
                  selection_ref=view['source_selection'],
                  compact_build_context=reference,
                  authoritative_symbol_lists_omitted_from_view=True)
    if include_selection:
        result['selection'] = io.read(view['source_selection'])
    return result
