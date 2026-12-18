# Docling Tester

From this directory, run `uv run --frozen docling-tester inventory --list` to verify the packaged hashes and list case IDs and profiles offline. Use `expectations-help` for result meanings and `run --help` for direct and gateway tests. `--match` selects case IDs; `--format` filters file types.

## Find a fixture

- [corpus.json](src/docling_tester/corpus.json) maps cases to inputs and reference files relative to [upstream/](src/docling_tester/upstream/). It also records hashes, skips, upstream revision and supplemental sources.
- [corpus.py](src/docling_tester/corpus.py) validates the inventory. [compare.py](src/docling_tester/compare.py) and [upstream_assertions.py](src/docling_tester/upstream_assertions.py) check conversion results. [questions.json](src/docling_tester/questions.json) contains the gateway question set.
- [vendor_docling.py](scripts/vendor_docling.py) imports the pinned upstream tree from a local checkout into an empty snapshot directory. It does not rebuild the supplemental cases. Preserve the [upstream license](src/docling_tester/upstream/LICENSE) and review any inventory changes before replacing fixtures.
