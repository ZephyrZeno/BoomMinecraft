"""Source initialization dependencies for reference-input boolean predicates."""
from pathlib import Path
import importlib.util
ROOT=Path(__file__).resolve().parents[1]
def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
F=load('reference_predicate_initializer_contract','normal-lambda-reference-predicate-source.py')
OLD=load('reference_predicate_initializer_preserved_API','normal-lambda-int-predicate-initialization-source.py')
dependencies=F.clone(OLD.dependencies,F=F)
verify=F.clone(OLD.verify,dependencies=dependencies)
