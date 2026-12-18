"""Rebuild the physical definition bank and type sorts for verified hidden classes."""
import importlib.util
from pathlib import Path
from types import SimpleNamespace


path = Path(__file__).with_name('lookup-field-flow-runtime-source.py')
spec = importlib.util.spec_from_file_location('field_runtime', path)
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)
T, require = R.T, R.require


class Bank(T.Bank):
    """Use the caller's digest-checked reader even inside retained capture proofs."""
    def __init__(self, io, binding):
        super().__init__(io, binding)
        captured = self.renderer.B
        shadow = R.D.TOOLS.shadow
        namespace = shadow(captured.N, read=io.read, checked=io.checked)

        def definition(parent, capture, source):
            return captured.C.definition(parent, capture, source, namespace_api=namespace)

        provider = shadow(captured.C, definition=definition)
        validate = R.clone(captured.validate_templates_v5, N=namespace, C=provider)
        local = shadow(captured, N=namespace, C=provider, validate_templates_v5=validate)
        self.renderer = shadow(self.renderer, B=local,
                               data_assembly_v6=R.clone(self.renderer.data_assembly_v6, B=local))


def append(bank, old, namespace, names):
    require(namespace['source_families'] == ['field']
            and len(namespace['templates']) == len(old['templates']) + 1
            and names[-1:] == ['java/lang/invoke/LambdaForm$MH'],
            'One new ordinary getter template required')
    families = ((R.F.FIELD, R.KEY, None),)
    run = R.clone(T._append, E=SimpleNamespace(B=SimpleNamespace(FAMILIES=families)))
    return run(bank, old, namespace, names)


def project(io, context, sources, kernel_origin, preflight_ref, preparation, providers, emission_ref,
            machine_ref, output):
    view, inputs = R.replay(io, context, sources, kernel_origin, preflight_ref, preparation,
                            providers, emission_ref, machine_ref)
    return project_verified(io, context, preparation, emission_ref, machine_ref, output, view, inputs)


def append_special(bank, old, namespace, names):
    require(namespace['source_families'] == ['special']
            and len(namespace['templates']) == len(old['templates']) + 1
            and names[-1:] == ['java/lang/invoke/LambdaForm$DMH'],
            'One new special template required')
    families = ((R.F.ROUTE.SPECIAL, R.SPECIAL_KEY, None),)
    return R.clone(_special, E=SimpleNamespace(B=SimpleNamespace(FAMILIES=families)))(bank, old, namespace, names)


_special, SPECIAL_INVERSE = T.H.project(T.T._append, [
        ("['java/lang/invoke/LambdaForm$DMH', 'java/lang/invoke/LambdaForm$MH']",
         "['java/lang/invoke/LambdaForm$DMH']"),
        ("('invokeStatic' if index == retained else 'invoke')", "'invokeSpecial'"),
        ("both new families", "one special family")],
        {})


def _typed_appender(owner):
    return T.H.project(T.T._append, [
        ("['java/lang/invoke/LambdaForm$DMH', 'java/lang/invoke/LambdaForm$MH']", repr([owner])),
        ("('invokeStatic' if index == retained else 'invoke')", "TYPED_ENTRY"),
        ("both new families", "one typed family")], {})


_bound, BOUND_INVERSE = _typed_appender(R.F.ROUTE.BOUND.BOUND)
_interface, INTERFACE_INVERSE = _typed_appender('java/lang/invoke/LambdaForm$DMH')
_reference, REFERENCE_INVERSE = _typed_appender(R.F.ROUTE.TYPED.OWNER)


def _append_typed(bank, old, namespace, names, family, owner, emitter):
    require(namespace['source_families'] == [family] and namespace['slots']
            and len(namespace['templates']) == len(old['templates']) + 1
            and names[-1:] == [owner], 'One matching typed template required')
    entry = namespace['slots'][0]['methods'][0]
    R.F.typed_signature(family, entry['descriptor'])
    require(all(slot['methods'][0]['descriptor'] == entry['descriptor']
                and slot['methods'][0]['name'] == entry['name'] for slot in namespace['slots']),
            'Typed slots must share one original method name and signature')
    reader, key = R.FAMILY_SOURCES[family]
    families = ((reader, key, None),)
    run = R.clone(emitter, E=SimpleNamespace(B=SimpleNamespace(FAMILIES=families)), TYPED_ENTRY=entry['name'])
    return run(bank, old, namespace, names)


def append_bound(bank, old, namespace, names):
    return _append_typed(bank, old, namespace, names, 'bound_double', R.F.ROUTE.BOUND.BOUND, _bound)


def append_bound_long(bank, old, namespace, names):
    return _append_typed(bank, old, namespace, names, 'bound_long', R.F.ROUTE.BOUND.BOUND, _bound)


def append_reference(bank, old, namespace, names):
    return _append_typed(bank, old, namespace, names, 'reference_double', R.F.ROUTE.TYPED.OWNER, _reference)


def append_long(bank, old, namespace, names):
    return _append_typed(bank, old, namespace, names, 'long', R.F.ROUTE.TYPED.OWNER, _reference)


def append_typed(bank, old, namespace, names):
    return _append_typed(bank, old, namespace, names, 'typed', R.F.ROUTE.TYPED.OWNER, _reference)


def append_interface(bank, old, namespace, names):
    require(namespace['definition_profile'] == R.INTERFACE.PROFILE
            and len(namespace['templates']) == len(old['templates']) + 1,
            'One interface entry required')
    families = ((R.INTERFACE, R.INTERFACE_KEY, None),)
    render = R.clone(_interface, E=SimpleNamespace(B=SimpleNamespace(FAMILIES=families)),
                     TYPED_ENTRY='invokeInterface')
    return render(bank, old, namespace, names)


def project_verified(io, context, preparation, emission_ref, machine_ref, output, view, inputs):
    """Render only the family whose complete source and assembly have just been replayed."""
    family = view['batch_groups'][0]['family']
    layouts = {'field': (append, T.APPEND_INVERSE), 'special': (append_special, SPECIAL_INVERSE),
               'interface': (append_interface, INTERFACE_INVERSE),
               'bound_double': (append_bound, BOUND_INVERSE), 'bound_long': (append_bound_long, BOUND_INVERSE),
               'typed': (append_typed, REFERENCE_INVERSE),
               'long': (append_long, REFERENCE_INVERSE),
               'reference_double': (append_reference, REFERENCE_INVERSE)}
    require(family in layouts, 'Unexpected definition family')
    append_slots, append_inverse = layouts[family]
    binding = view['native_capacity_binding']

    def recheck(ns, batch):
        capacity = binding if family == 'interface' else None
        require(batch == io.read(preparation)
                and R.group_view(ns, batch, preparation, family=family, capacity=capacity) == view,
                'Physical tables must refer to the replayed source and namespace')

    # The typed families carry a table from compilation. The writer
    # independently checks its prefix, canonical IDs, epoch and new reference sorts.
    source = """require([slot['type_id'] for slot in ns['slots']] ==
            list(range(before['type_capacity'], ns['type_capacity'])), 'Dense new reference IDs required')
    extended = io.save(output/'reference-sorts.bin', old_sorts+bytes([1])*len(ns['slots']))
    final = dict(before, type_capacity=ns['type_capacity'], type_sort_table=extended)"""
    if family == 'special' or family in R.TYPED_HANDLES:
        source = "inputs.append(batch['new_BSPC'])\n    final = io.read(batch['new_BSPC'])"
    binding_check = "require(ns['native_capacity_binding'] == renderer.binding, 'Actual named Lookup capacity binding required')"
    edits = []
    if family == 'interface':
        edits.append((binding_check, "require(binding == renderer.binding and binding['actual_build'] == target, "
                      "'Current definition kernel required')"))
    run, inverse = T.H.project(T.T.project, edits + [
        ("io.read(support['emission'])", "io.read(emission_ref)"),
        ("io.read(emission['batch'])", "io.read(emission['source_preparation'])"),
        ("""paths = context['prefix']['base']
    with E.B.STATIC.C.S.base_scope(Path(paths['batch']), Path(paths['plan'])):
        sources = E.B.STATIC.C.Sources(Path(paths['batch']), Path(paths['plan']))
        E.replay(io, context, sources, batch)""", "recheck(ns, batch)"),
        ("renderer = _Bank(io, context)", "renderer = Bank(io, binding)"),
        ("support_ref, support['emission'], emission['batch'], nsref",
         "support_ref, emission_ref, *replayed, *api_sources, nsref"),
        ("for g in batch['groups']", "for g in groups"),
        ("final = support['final_table']", source)],
        dict(recheck=recheck, replayed=inputs, groups=view['batch_groups'], emission_ref=emission_ref,
             binding=binding, Bank=Bank, _append=append_slots,
             api_sources=[io.artifact(__file__), io.artifact(T.__file__)]))
    ref = run(io, context, machine_ref, output)
    return ref, dict(append=append_inverse, project=inverse)
