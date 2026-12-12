"""Original ClassData, complete static-long keys and scalar reference maps."""
import importlib.util
from pathlib import Path
import types

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT/'scripts'/filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


F = load('static_long_support_original', 'derived-lambdaform-static-long-source.py')
BASE = load('static_long_support_retained', 'derived-lambdaform-static-key-support-source.py')
K = load('static_long_support_key', 'method-handle-link-static-long-source.py')
J = load('static_long_support_current_types', 'derived-lambdaform-reference-long-support-source.py')
S, V, B, H, T, require = BASE.S, BASE.V, BASE.B, BASE.H, BASE.T, F.require


def _static_key(site):
    model = site['key_model']
    return model, K.validate_model(model)


def _edits(proof):
    return [(row['before'], row['after'].replace('lambdaform-dmh-static-init', F.PROFILE)
             .replace('static_init', 'static_key').replace('invokeStaticInit', 'invokeStatic'))
            for row in proof['edits']]


_old_return = ("expected_return = 109940 if special and site['invocation_descriptor'].endswith(')I') "
               "else 109944 if (dmh or delegate) and site['invocation_descriptor'].endswith(')V') else 4591")
_checked, VALIDATOR_SOURCE_INVERSE = H.project(B._validated_slots,
    _edits(S.VALIDATOR_SOURCE_INVERSE) + [
        (_old_return, 'expected_return = 109941 if static_key else (' + _old_return.split(' = ', 1)[1] + ')')],
    dict(_static_key=_static_key))
_render, RENDERER_SOURCE_INVERSE = H.project(B.definition_assembly,
    _edits(S.RENDERER_SOURCE_INVERSE), dict(_static_key=_static_key))


def _validate(namespace, carrier, *, compilation_profile):
    ids = carrier['slots'][0]['call_sites'][0]['key_model']['canonical_type_ids']

    def descriptor(text, *, terminal_member=False, allow_int_result=False):
        parameters, result = F.C.P.signature(text)
        require(result == 'J' and parameters and len(parameters) <= 32 and
                (parameters[-1] == 'Ljava/lang/invoke/MemberName;') == terminal_member and
                all(kind in (F.OBJECT, 'I', 'J', 'F', 'D') for kind in
                    (parameters[:-1] if terminal_member else parameters)),
                'Exact static long descriptor and original MemberName control required')
        names = {F.OBJECT: 'Object', 'I': 'I', 'J': 'J', 'F': 'F', 'D': 'D',
                 'Ljava/lang/invoke/MemberName;': 'MemberName'}
        return [ids[names[kind]] for kind in parameters]

    checked = types.FunctionType(_checked.__code__, dict(_checked.__globals__,
        _dmh_descriptor=descriptor), _checked.__name__, _checked.__defaults__)
    checked.__kwdefaults__ = _checked.__kwdefaults__
    return checked(namespace, carrier, compilation_profile=compilation_profile)


def _reference_maps(namespace, carrier):
    return T.reference_maps(F, namespace, carrier)


def _canonical_types(sources, namespace, carrier):
    view = F.N.read(namespace['metadata_context'])
    owner = carrier['current_BSPC_owner']
    require(view['current_BSPC_owner'] == owner and view['actual_parent'] == namespace['parent'],
            'BSPC source must be bound to this actual-parent metadata view')
    build = F.N.read(namespace['parent'])
    require(owner['role'] == 'mhn-intrinsic-basic-signature-pool' and
            build['objects'].count(owner['object']) == 1,
            'Unique actual selected BSPC owner required')
    canonical = J.check_current_types(F.N.checked(owner['assembly']).read_text('utf8'),
                                       namespace['old_type_capacity'])
    for slot in carrier['slots']:
        model = slot['call_sites'][0]['key_model']
        require(all(model['canonical_type_ids'].get(name) == value
                    for name, value in J.TYPE_IDS.items()) and
                model['full_return_type_ID'] == canonical['canonical_type_ids']['J'],
                'Exact current long identity and complete canonical keys required')
    return T.canonical_types(F, sources, namespace, carrier)


validate, VALIDATE_SOURCE_INVERSE = H.project(V.validate,
    [(row['before'], row['after']) for row in BASE.VALIDATE_SOURCE_INVERSE['edits']],
    dict(F=F, _validate=_validate, _reference_maps=_reference_maps, _canonical_types=_canonical_types))
_assembly, ASSEMBLY_SOURCE_INVERSE = H.project(V.assembly,
    [('signature_kind=1', 'signature_kind=2'),
     ('int_result_is_GC_reference=False', 'long_result_is_GC_reference=False')],
    dict(F=F, validate=validate, _render=_render,
         VALIDATOR_SOURCE_INVERSE=VALIDATOR_SOURCE_INVERSE,
         RENDERER_SOURCE_INVERSE=RENDERER_SOURCE_INVERSE))


def assembly(*args):
    result = _assembly(*args)
    result.update(result_descriptor='J', result_JVM_slots=2, result_operand_values=1,
                  current_type_Source=F.A.artifact(J.__file__),
                  static_long_key_Source=F.A.artifact(K.__file__))
    return result
