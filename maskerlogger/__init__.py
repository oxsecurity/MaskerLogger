"""
Init file for maskerlogger package.
"""

from maskerlogger.masker import SecretMasker  # noqa
from maskerlogger.masker_formatter import MaskerFormatter, MaskerFormatterJson, SKIP_MASK  # noqa
from maskerlogger.utils import TimeoutException  # noqa

__version__ = "1.1.1"
