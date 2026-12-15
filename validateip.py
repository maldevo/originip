"""Deprecated compatibility shim for the pre-2.0 ``validateip`` module.

Active checks through this API are intentionally disabled because it lacked
authorization and scope controls.  Use :class:`originip.validation.Validator`
through the CLI with ``--authorized`` and an allowlist.
"""

from originip.legacy import ValidateIP

__all__ = ["ValidateIP"]
