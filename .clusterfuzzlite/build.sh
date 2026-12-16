#!/bin/bash -eu
# Build each atheris target in fuzz/ into $OUT, with its seed corpus.
pip3 install --require-hashes -r .github/requirements/runtime.txt
pip3 install --no-deps -e .
python3 fuzz/make_seeds.py . /tmp/seeds
for fuzzer in fuzz/fuzz_*.py; do
    name=$(basename "$fuzzer" .py)
    compile_python_fuzzer "$fuzzer"
    (cd "/tmp/seeds/$name" && zip -q -r "$OUT/${name}_seed_corpus.zip" .)
done
