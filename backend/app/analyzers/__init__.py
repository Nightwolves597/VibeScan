"""Route intelligence: a framework-aware route inventory and the detectors built on it.

Everything under this package except ``run.py`` runs in the hardened child process
(``python -I -m app.analyzers <manifest.json> <out.json>``) and imports only the standard
library, ``regex`` and ``app.analyzers.*``. Uploaded code is never imported or executed: Python
is read with ``ast.parse`` and ``textutil.const_value``, JS/TS with our own tokenizer. Importing
this package has no side effects.
"""
