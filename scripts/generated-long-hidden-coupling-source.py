"""Route long signatures without changing retained original array bindings."""
from pathlib import Path
import importlib.util
import types

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT/'scripts'/filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BASE = load('long_coupling_retained', 'generated-mixed-hidden-coupling-source.py')
M = load('long_coupling_families', 'generated-long-hidden-batch-source.py')
T = load('long_coupling_sites', 'derived-lambdaform-reference-long-integration-source.py')
B = M.CAP.shadow(M, TYPED=M.BASE.TYPED)
CP, S, require = BASE.CP, BASE.S, M.require


def signature_api(schema):
    family = M.family_for_schema(schema)
    return T if family == 'long' else BASE.signature_api(schema)


_resolver = types.FunctionType(BASE.resolver.__code__, dict(
    BASE.resolver.__globals__, B=B, __file__=__file__), BASE.resolver.__name__)


def resolver(sources, namespace, *, read):
    resolve, model = _resolver(sources, namespace, read=read)
    model['Source_APIs'].append(M.F.A.artifact(BASE.__file__))
    return resolve, model
