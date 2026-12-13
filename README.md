# Evidence Toolkit

See which files changed, moved or appeared twice between two local scans.

[Try the interactive demo](https://jtcorthorn.github.io/evidence-toolkit/) · [Download v1.0.0](https://github.com/jtcorthorn/evidence-toolkit/archive/refs/tags/v1.0.0.zip)

## First scan

Unzip the download, open a terminal in the extracted folder and use Python 3.10 or later. No dependencies or accounts.

```sh
python demo.py
```

The demo revises a print run, then makes a copy in a temporary folder. Expect modified, then duplicate_location.

## Scan your own collection

Copy example/instance.json into a trusted folder you control. Review the allowed extensions and exclusions. Run twice, editing a document between runs. Replace the example path with your configuration file.

```sh
python inventory.py --config example/instance.json --full-hash
```

Read .evidence/LATEST.json for coverage and counts, scans/ inside .evidence for dated changes, state.json for the baseline and queue.json for unreviewed content. Keep all scan data private. Use one writer. A partial scan retains prior observations. For a different scope preserve the old state and start with a fresh state directory.

Without --full-hash the fast scan can miss edits preserving size and modification time. Identical SHA-256 hashes indicate identical bytes. They cannot tell you which edition was approved. A move is inferred from matching content at a new location. Missing means absent from the scanned scope. No source file is deleted or edited.

Run tests with `python -m unittest discover -s tests`.

## Credits and license

The workspace approach was informed by [ICM Architect](https://github.com/RinDig/icm-architect) by Jake Van Clief and the [Interpretable Context Methodology](https://arxiv.org/abs/2603.16021) by Jake Van Clief and David McDermott. This independent project does not bundle their skill or imply endorsement.

MIT. See [LICENSE](LICENSE) and [credits](THIRD_PARTY_NOTICES.md).
