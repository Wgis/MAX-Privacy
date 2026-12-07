"""MAX-Privacy build pipeline package.

Thin delegation layer over the established engine.py / patch.py / scripts
implementations: algorithms are not duplicated, only re-exposed behind a
stable API and the `python -m maxprivacy` command line.
"""
__version__ = '2.0.0'
