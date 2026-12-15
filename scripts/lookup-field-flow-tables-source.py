"""Rebuild the physical definition bank and type sorts for one verified field getter."""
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
    binding = view['native_capacity_binding']

    def recheck(ns, batch):
        require(batch == io.read(preparation) and R.group_view(ns, batch, preparation) == view,
                'Physical tables must refer to the replayed source and namespace')

    # Field forms use ordinary calls. There is no new signature-polymorphic
    # site or intermediate signature table, only the appended reference IDs.
    run, inverse = T.H.project(T.T.project, [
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
        ("final = support['final_table']",
         """require([slot['type_id'] for slot in ns['slots']] ==
            list(range(before['type_capacity'], ns['type_capacity'])), 'Dense new reference IDs required')
    extended = io.save(output/'reference-sorts.bin', old_sorts+bytes([1])*len(ns['slots']))
    final = dict(before, type_capacity=ns['type_capacity'], type_sort_table=extended)""")],
        dict(recheck=recheck, replayed=inputs, groups=view['batch_groups'], emission_ref=emission_ref,
             binding=binding, Bank=Bank, _append=append, api_sources=[io.artifact(__file__), io.artifact(T.__file__)]))
    ref = run(io, context, machine_ref, output)
    return ref, dict(append=T.APPEND_INVERSE, project=inverse)
