import os
import re

from maskerlogger.ahocorasick_regex_match import RegexMatcher

DEFAULT_SECRETS_CONFIG_PATH = os.path.join(os.path.dirname(__file__), "config/gitleaks.toml")


class SecretMasker:
    """Finds and masks secrets in any text, independent of logging."""

    def __init__(
        self,
        regex_config_path: str = DEFAULT_SECRETS_CONFIG_PATH,
        redact: int = 100,
        timeout_seconds: int = 3,
    ) -> None:
        """Initialize the SecretMasker.

        Args:
            regex_config_path: Path to the TOML configuration file containing regex patterns.
            redact: Percentage of sensitive data to redact (0-100). 100 means full masking.
            timeout_seconds: Timeout in seconds for regex matching operations to prevent hangs.

        Raises:
            FileNotFoundError: If the configuration file is not found.
            ValueError: If redact percentage is invalid or configuration is malformed.
        """
        self.regex_matcher = RegexMatcher(regex_config_path, timeout_seconds)
        self.redact = self._validate_redact(redact)

    @staticmethod
    def _validate_redact(redact: int | str) -> int:
        try:
            redact_int = int(redact)
        except (ValueError, TypeError) as e:
            raise ValueError(
                f"Redact value must be a number, got {type(redact).__name__}: {redact}"
            ) from e

        if not (0 <= redact_int <= 100):
            raise ValueError("Redact value must be between 0 and 100")

        return redact_int

    def _mask_secret(self, msg: str, matches: list[re.Match]) -> str:
        """Masks the sensitive data in the log message."""
        if not matches:
            return msg

        # Create a character array to track which positions should be masked
        # Each element will be True if that character should be masked
        mask_positions = [False] * len(msg)

        # Process all matches and mark positions for masking
        for match in matches:
            masked_something = False

            # If there are capture groups, try to process each group (starting from 1)
            if match.groups():
                for group_index in range(1, len(match.groups()) + 1):
                    group = match.group(group_index)
                    if group:  # Process non-empty groups
                        group_start = match.start(group_index)
                        group_end = match.end(group_index)
                        redact_length = int((len(group) / 100) * self.redact)

                        # Mark positions for masking (only the first redact_length characters)
                        for pos in range(group_start, min(group_start + redact_length, group_end)):
                            mask_positions[pos] = True
                        masked_something = True

            # If no capture groups exist, or all capture groups were None/empty,
            # fall back to masking the entire match (group 0)
            if not masked_something:
                full_match = match.group(0)
                if full_match:
                    group_start = match.start(0)
                    group_end = match.end(0)
                    redact_length = int((len(full_match) / 100) * self.redact)

                    # Mark positions for masking (only the first redact_length characters)
                    for pos in range(group_start, min(group_start + redact_length, group_end)):
                        mask_positions[pos] = True

        # Build the masked string by replacing marked positions with asterisks
        result = []
        for i, char in enumerate(msg):
            if mask_positions[i]:
                result.append("*")
            else:
                result.append(char)

        return "".join(result)

    def mask_text(self, text: str) -> str:
        """Return the text with every detected secret masked.

        Raises:
            TimeoutException: If matching takes longer than timeout_seconds.
        """
        return self._mask_secret(text, self.regex_matcher.match_regex_to_line(text) or [])
