"""Deprecated compatibility shim for the pre-2.0 ``reconip`` module.

Use :mod:`originip.engine`, :mod:`originip.providers` and
:mod:`originip.config` for new code.  ``ReconIP`` remains importable for
scripts that only gather passive observations.
"""

from originip.legacy import ReconIP

__all__ = ["ReconIP"]
