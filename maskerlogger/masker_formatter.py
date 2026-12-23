import logging
from abc import ABC

try:
    from pythonjsonlogger import json as jsonlogger
except ImportError:
    from pythonjsonlogger import jsonlogger

from maskerlogger.masker import DEFAULT_SECRETS_CONFIG_PATH, SecretMasker
from maskerlogger.utils import TimeoutException

_APPLY_MASK = "apply_mask"
SKIP_MASK = {_APPLY_MASK: False}


class AbstractMaskedLogger(SecretMasker, ABC):  # noqa B024
    """Abstract base class for loggers that mask sensitive data in log messages.

    This class applies SecretMasker to the message, arguments and traceback of log records.
    """

    def __init__(
        self,
        regex_config_path: str = DEFAULT_SECRETS_CONFIG_PATH,
        redact: int = 100,
        timeout_seconds: int = 3,
        withhold_on_timeout: bool = False,
    ) -> None:
        """Initialize the AbstractMaskedLogger.

        Args:
            regex_config_path: Path to the TOML configuration file containing regex patterns.
            redact: Percentage of sensitive data to redact (0-100). 100 means full masking.
            timeout_seconds: Timeout in seconds for regex matching operations to prevent hangs.
            withhold_on_timeout: When masking times out, log a note instead of the unmasked text.
        """
        super().__init__(regex_config_path, redact, timeout_seconds)
        self.withhold_on_timeout = withhold_on_timeout

    def _mask_or_handle_timeout(self, text: str, description: str) -> str:
        """Mask the text. On timeout return it unmasked, or a note if withhold_on_timeout is set."""
        try:
            return self.mask_text(text)
        except TimeoutException:
            if self.withhold_on_timeout:
                return f"{description} withheld, masking it timed out ({len(text)} characters)"
            return text

    def _mask_message(self, record: logging.LogRecord) -> None:
        """Mask the message with its arguments filled in.

        A text message without secrets keeps its arguments, for handlers that need them.
        """
        try:
            message = record.getMessage()
        except Exception:
            record.msg = f"{record.msg} (log arguments withheld, they do not match the message)"
            record.args = None
            message = record.msg

        masked_message = self._mask_or_handle_timeout(message, "log message")
        if masked_message != message or not isinstance(record.msg, str):
            record.msg = masked_message
            record.args = None

    def _mask_sensitive_data(self, record: logging.LogRecord) -> None:
        """Applies masking to the sensitive data in the log message and traceback."""
        self._mask_message(record)

        if record.exc_text:
            record.exc_text = self._mask_or_handle_timeout(record.exc_text, "traceback")
        elif record.exc_info:
            traceback_text = logging.Formatter().formatException(record.exc_info)
            masked_traceback = self._mask_or_handle_timeout(traceback_text, "traceback")
            if masked_traceback != traceback_text:
                record.exc_text = masked_traceback


# Normal Masked Logger - Text-Based Log Formatter
class MaskerFormatter(logging.Formatter, AbstractMaskedLogger):
    def __init__(
        self,
        fmt: str,
        regex_config_path: str = DEFAULT_SECRETS_CONFIG_PATH,
        redact: int = 100,
        timeout_seconds: int = 3,
        withhold_on_timeout: bool = False,
    ) -> None:
        """Initializes the MaskerFormatter.

        Args:
            fmt (str): Format string for the logger.
            regex_config_path (str): Path to the configuration file for regex patterns.
            redact (int): Percentage of the sensitive data to redact.
            timeout_seconds (int): Timeout in seconds for regex matching operations.
            withhold_on_timeout (bool): When masking times out, log a note instead of the
                unmasked text.
        """
        logging.Formatter.__init__(self, fmt)
        AbstractMaskedLogger.__init__(
            self, regex_config_path, redact, timeout_seconds, withhold_on_timeout
        )

    def format(self, record: logging.LogRecord) -> str:
        """Formats the log record as text and applies masking."""
        if getattr(record, _APPLY_MASK, True):
            self._mask_sensitive_data(record)

        return super().format(record)


# JSON Masked Logger - JSON-Based Log Formatter
class MaskerFormatterJson(jsonlogger.JsonFormatter, AbstractMaskedLogger):
    def __init__(
        self,
        fmt: str,
        regex_config_path: str = DEFAULT_SECRETS_CONFIG_PATH,
        redact: int = 100,
        timeout_seconds: int = 3,
        withhold_on_timeout: bool = False,
    ) -> None:
        """Initializes the MaskerFormatterJson.

        Args:
            fmt (str): Format string for the logger.
            regex_config_path (str): Path to the configuration file for regex patterns.
            redact (int): Percentage of the sensitive data to redact.
            timeout_seconds (int): Timeout in seconds for regex matching operations.
            withhold_on_timeout (bool): When masking times out, log a note instead of the
                unmasked text.
        """
        jsonlogger.JsonFormatter.__init__(self, fmt)
        AbstractMaskedLogger.__init__(
            self, regex_config_path, redact, timeout_seconds, withhold_on_timeout
        )

    def format(self, record: logging.LogRecord) -> str:
        """Formats the log record as JSON and applies masking."""
        if getattr(record, _APPLY_MASK, True):
            self._mask_sensitive_data(record)

        return str(super().format(record))

    def formatException(self, exc_info: tuple[type, BaseException, object]) -> str:
        # Get the formatted exception string from the base class
        formatted = super().formatException(exc_info)
        return self._mask_or_handle_timeout(str(formatted), "traceback")
