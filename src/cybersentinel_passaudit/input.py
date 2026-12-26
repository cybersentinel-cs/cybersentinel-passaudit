"""Bounded local password input loading."""

from pathlib import Path

MAX_INPUT_BYTES = 10 * 1024 * 1024


class PasswordInputError(ValueError):
    """Raised when password input cannot be safely loaded."""


def load_passwords(path_value: str | Path) -> list[str]:
    """Load one password per line without logging or persisting the values."""
    path = Path(path_value)
    try:
        if path.stat().st_size > MAX_INPUT_BYTES:
            raise PasswordInputError("Password input exceeds the 10 MiB size limit.")
        with path.open("rb") as handle:
            raw = handle.read(MAX_INPUT_BYTES + 1)
        if len(raw) > MAX_INPUT_BYTES:
            raise PasswordInputError("Password input exceeds the 10 MiB size limit.")
        content = raw.decode("utf-8")
    except PasswordInputError:
        raise
    except (OSError, UnicodeError) as exc:
        raise PasswordInputError(f"Unable to read password input: {exc}") from exc
    passwords = [line for line in content.splitlines() if line != ""]
    if not passwords:
        raise PasswordInputError("Password input contains no non-empty records.")
    if len(passwords) > 100_000:
        raise PasswordInputError("Password input exceeds the 100,000-record limit.")
    return passwords
