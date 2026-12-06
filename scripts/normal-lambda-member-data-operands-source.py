"""Bound MHRM DWORD lists by operand count as well as source-line length.

The earlier formatter and its byte-exact inverse remain unchanged. A list of
50 four-digit IDs is only 256 characters, yet exceeds MASM's statement budget.
The separate formatter keeps at most 16 values on each admitted data line.
"""
from pathlib import Path
import importlib.util

ROOT=Path(__file__).resolve().parents[1]

def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value

BASE=load('member_operands_preserved_formatter','normal-lambda-member-data-lines-source.py')
H=load('member_operands_complete_inverse','normal-lambda-initializer-source.py')
wrap,SOURCE_INVERSE=H.project(BASE.wrap,[
    ('if len(line)>512 else line','if len(numbers)>16 or len(line)>512 else line')],{})
restore=BASE.restore
