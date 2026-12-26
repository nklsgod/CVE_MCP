"""Loads a YAML file into a schema and reports errors by field name, never by content."""

from pathlib import Path
from typing import TypeVar

import yaml
from pydantic import BaseModel, ValidationError

MAX_BYTES = 1024 * 1024
MAX_ERRORS = 20

Model = TypeVar("Model", bound=BaseModel)


class ConfigError(Exception):
    """The messages name fields and lines, but never values, because values may be sensitive."""

    def __init__(self, errors: list[str]):
        super().__init__("; ".join(errors))
        self.errors = errors


def _field_name(location: tuple[int | str, ...]) -> str:
    name = ""
    for part in location:
        name += f"[{part}]" if isinstance(part, int) else f".{part}" if name else str(part)
    return name or "file"


def load_model(path: Path, model: type[Model]) -> Model:
    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_BYTES + 1)
        text = raw.decode("utf-8-sig")
    except FileNotFoundError:
        raise ConfigError(["file not found"]) from None
    except UnicodeDecodeError:
        raise ConfigError(["file is not valid UTF-8"]) from None
    except OSError as exc:
        raise ConfigError([f"file cannot be read ({type(exc).__name__})"]) from None
    if len(raw) > MAX_BYTES:
        raise ConfigError(["file is larger than 1 MB"])
    try:
        # Nested aliases can expand a tiny file to gigabytes ("billion laughs").
        if any(isinstance(token, yaml.AliasToken) for token in yaml.scan(text, Loader=yaml.SafeLoader)):
            raise ConfigError(["YAML aliases (*name) are not allowed"])
        data = yaml.safe_load(text)
    except yaml.MarkedYAMLError as exc:
        mark = exc.problem_mark
        where = f" in line {mark.line + 1}, column {mark.column + 1}" if mark else ""
        raise ConfigError([f"invalid YAML{where}"]) from None
    except (yaml.YAMLError, ValueError, RecursionError):
        raise ConfigError(["invalid YAML"]) from None
    try:
        return model.model_validate({} if data is None else data)
    except ValidationError as exc:
        errors = []
        for error in exc.errors(include_input=False, include_url=False)[:MAX_ERRORS]:
            message = "unknown field" if error["type"] == "extra_forbidden" else error["msg"]
            errors.append(f"{_field_name(error['loc'])}: {message}")
        raise ConfigError(errors) from None
