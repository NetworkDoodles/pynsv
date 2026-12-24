"""The schema markers Genie parsers declare their output with, and a checker for them.

Written from how the parsers use the markers. A schema is a nested dict whose
keys are literal names, ``Any()`` for "any name", or ``Optional(...)`` around
either; values are types, literals, nested schemas or one of the combinators.
"""
from __future__ import annotations

from collections.abc import Iterator


class SchemaError(Exception):
    """Parser output doesn't match the schema the parser declares."""


class SchemaMissingKeyError(SchemaError):
    pass


class SchemaTypeError(SchemaError):
    pass


class SchemaUnsupportedKeyError(SchemaError):
    pass


class SchemaEmptyParserError(Exception):
    """The parser found nothing it recognised in the output."""


class Any:
    """As a key: any name. As a value: anything."""

    def __init__(self, *args: object, **kwargs: object) -> None:
        pass


class Optional:
    """A key that may be absent."""

    def __init__(self, key: object, *args: object, **kwargs: object) -> None:
        self.key = key


class _Combinator:
    def __init__(self, *choices: object, **kwargs: object) -> None:
        self.choices = choices


class Or(_Combinator):
    """Matches when any choice does."""


class And(_Combinator):
    """Matches when every choice does."""


class Use:
    """Matches when the function accepts the value without raising."""

    def __init__(self, function: object, *args: object, **kwargs: object) -> None:
        self.function = function


class ListOf:
    """A list whose every item matches."""

    def __init__(self, item: object, *args: object, **kwargs: object) -> None:
        self.item = item


class Default:
    """A value with a fallback; only the value's shape is checked here."""

    def __init__(self, schema: object = None, *args: object, **kwargs: object) -> None:
        self.schema = schema


class Schema:
    """A wrapper some parsers put around a schema."""

    def __init__(self, schema: object = None, *args: object, **kwargs: object) -> None:
        self.schema = schema

    def validate(self, data: object) -> object:
        return validate(self.schema, data)


def validate(schema: object, data: object) -> object:
    """Hold ``data`` to ``schema`` and return it. Raises SchemaError when it doesn't fit.

    A function used as a schema value (``hex``, or anything inside ``Use``)
    converts the value, so the result can differ from what was passed in.
    """
    return _check(schema, data, ())


def _where(path: tuple[object, ...]) -> str:
    return " > ".join(str(p) for p in path) or "top level"


def _convert(function: object, data: object, path: tuple[object, ...]) -> object:
    try:
        return function(data)  # type: ignore[operator]
    except Exception as exc:
        raise SchemaTypeError(f"{_where(path)}: {data!r} was refused: {exc}") from exc


def _check(schema: object, data: object, path: tuple[object, ...]) -> object:
    if isinstance(schema, Any):
        return data
    if isinstance(schema, Schema | Default):
        return data if schema.schema is None else _check(schema.schema, data, path)
    if isinstance(schema, Optional):
        return _check(schema.key, data, path)
    if isinstance(schema, Or):
        for choice in schema.choices:
            try:
                return _check(choice, data, path)
            except SchemaError:
                continue
        raise SchemaTypeError(f"{_where(path)}: {data!r} fits none of the allowed forms")
    if isinstance(schema, And):
        for choice in schema.choices:
            data = _check(choice, data, path)
        return data
    if isinstance(schema, Use):
        return _convert(schema.function, data, path)
    if isinstance(schema, ListOf):
        if not isinstance(data, list):
            raise SchemaTypeError(f"{_where(path)}: expected a list, got {type(data).__name__}")
        return [_check(schema.item, item, (*path, i)) for i, item in enumerate(data)]
    if isinstance(schema, dict):
        return _check_dict(schema, data, path)
    if isinstance(schema, list | tuple | set):
        # A container of allowed item forms.
        if not isinstance(data, type(schema)):
            raise SchemaTypeError(
                f"{_where(path)}: expected a {type(schema).__name__}, got {type(data).__name__}")
        if not schema:
            return data
        return type(schema)(_check(Or(*schema), item, (*path, i)) for i, item in enumerate(data))
    if isinstance(schema, type):
        if not isinstance(data, schema) and not (schema is float and isinstance(data, int)):
            raise SchemaTypeError(
                f"{_where(path)}: expected {schema.__name__}, got {type(data).__name__} {data!r}")
        return data
    if callable(schema):
        return _convert(schema, data, path)
    if schema != data:
        raise SchemaTypeError(f"{_where(path)}: expected {schema!r}, got {data!r}")
    return data


def _unwrap(key: object) -> tuple[object, bool]:
    """A schema key without its Optional wrapper, and whether it had one."""
    optional = False
    while isinstance(key, Optional):
        key, optional = key.key, True
    return key, optional


def _is_literal(key: object) -> bool:
    return not isinstance(key, Any | _Combinator | Use | type) and not callable(key)


def _key_fits(pattern: object, key: object) -> bool:
    try:
        _check(pattern, key, ())
    except SchemaError:
        return False
    return True


def _candidates(schema: dict[object, object], key: object) -> Iterator[object]:
    """The schema values a data key could be checked against, most specific first."""
    patterns = []
    for raw, value in schema.items():
        pattern, _ = _unwrap(raw)
        if _is_literal(pattern):
            if pattern == key:
                yield value
        else:
            patterns.append((pattern, value))
    for pattern, value in patterns:
        if not isinstance(pattern, Any) and _key_fits(pattern, key):
            yield value
    for pattern, value in patterns:
        if isinstance(pattern, Any):
            yield value


def _check_dict(schema: dict[object, object], data: object,
                path: tuple[object, ...]) -> dict[object, object]:
    if not isinstance(data, dict):
        raise SchemaTypeError(
            f"{_where(path)}: expected a dict, got {type(data).__name__} {data!r}")
    result: dict[object, object] = {}
    for key, value in data.items():
        first_error: SchemaError | None = None
        matched = False
        for candidate in _candidates(schema, key):
            matched = True
            try:
                result[key] = _check(candidate, value, (*path, key))
                first_error = None
                break
            except SchemaError as exc:
                first_error = first_error or exc
        if not matched:
            raise SchemaUnsupportedKeyError(f"{_where(path)}: unexpected key {key!r}")
        if first_error:
            raise first_error
    for raw in schema:
        pattern, optional = _unwrap(raw)
        if not optional and _is_literal(pattern) and pattern not in data:
            raise SchemaMissingKeyError(f"{_where(path)}: missing key {pattern!r}")
    return result
