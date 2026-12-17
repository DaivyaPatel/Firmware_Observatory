"""Diagnostics for firmware images that do not fit the selected target."""


class UnsupportedTargetError(RuntimeError):
    """The image architecture or mapped memory is incompatible with the target."""
