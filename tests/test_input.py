import pytest

from cybersentinel_passaudit.input import PasswordInputError, load_passwords


def test_load_passwords_preserves_spaces_and_skips_empty_lines(tmp_path):
    path = tmp_path / "sample.txt"
    path.write_text(" first password \n\nsecond password\n")
    assert load_passwords(path) == [" first password ", "second password"]


def test_reject_empty_and_missing_input(tmp_path):
    path = tmp_path / "empty.txt"
    path.write_text("\n\n")
    with pytest.raises(PasswordInputError, match="no non-empty"):
        load_passwords(path)
    with pytest.raises(PasswordInputError, match="Unable to read"):
        load_passwords(tmp_path / "missing.txt")


def test_reject_oversized_input(tmp_path):
    from cybersentinel_passaudit.input import MAX_INPUT_BYTES

    path = tmp_path / "large.txt"
    path.write_bytes(b"x" * (MAX_INPUT_BYTES + 1))
    with pytest.raises(PasswordInputError, match="10 MiB"):
        load_passwords(path)
