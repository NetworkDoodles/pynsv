"""Stand-ins for the parts of pyATS and Genie that the open parser package imports.

``genie.libs.parser`` is Apache-2.0 and pure Python, but its modules import a base
class, schema markers and a few helpers from packages that ship only as compiled
wheels. When those packages aren't installed, the finder here supplies:

* ``genie.metaparser`` - a small ``MetaParser`` base class
* ``genie.metaparser.util.schemaengine`` and ``...exceptions`` - see ``_schema``
* everything else the parsers import - placeholders that are harmless while a
  module is being imported and raise ``GenieNeedsCore`` if a parser uses them

The finder goes last on ``sys.meta_path``, so real modules always win.
"""
from __future__ import annotations

import importlib.abc
import importlib.machinery
import inspect
import sys
import types
from collections.abc import Callable
from typing import Any

from . import _schema, _tabular


class GenieNeedsCore(RuntimeError):
    """The parser uses a part of pyATS or Genie that has no open implementation."""


def _importing() -> bool:
    """True when the nearest interesting caller is a module body, not a running parser."""
    frame = sys._getframe(2)
    while frame is not None:
        name = frame.f_code.co_name
        if name == "<module>":
            return True
        if name == "parse" and frame.f_globals.get("__name__") == __name__:
            return False
        frame = frame.f_back
    return False


class Placeholder:
    """Stands where something from the closed core would be.

    It can be called, subclassed, used as a decorator or have attributes read
    while a parser module is imported. Using it from a running parser raises.
    """

    def __init__(self, name: str = "pyats") -> None:
        self.__dict__["_name"] = name

    def _use(self, what: str) -> None:
        if not _importing():
            raise GenieNeedsCore(
                f"this parser uses {what}, which is part of the closed pyATS/Genie core")

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        self._use(self._name)
        if len(args) == 1 and not kwargs and (inspect.isfunction(args[0]) or
                                              inspect.isclass(args[0])):
            return args[0]          # used as a bare decorator
        return Placeholder(self._name)

    def __getattr__(self, name: str) -> Any:
        if name.startswith("__"):
            raise AttributeError(name)
        self._use(f"{self._name}.{name}")
        return Placeholder(f"{self._name}.{name}")

    def __mro_entries__(self, bases: tuple[object, ...]) -> tuple[type, ...]:
        return ()

    def __iter__(self) -> Any:
        return iter(())


class _PlaceholderModule(types.ModuleType):
    __all__: list[str] = []

    def __getattr__(self, name: str) -> Any:
        if name.startswith("__"):
            raise AttributeError(name)
        return Placeholder(f"{self.__name__}.{name}")


class _ExceptionModule(types.ModuleType):
    """A module of exception classes: any name asked for is one."""

    def __getattr__(self, name: str) -> Any:
        if name.startswith("__"):
            raise AttributeError(name)
        found = getattr(_schema, name, None)
        if not (isinstance(found, type) and issubclass(found, Exception)):
            found = type(name, (_schema.SchemaError,), {"__module__": self.__name__})
        setattr(self, name, found)
        return found


class _Device:
    """What a parser sees as ``self.device``: a way to run a command, and nothing else.

    Parsers are written, and tested upstream, to fetch their own output with
    ``device.execute``. So saved output is handed over that way: ``answers``
    holds it by command, and anything else goes to ``send``.
    """

    def __init__(self, send: Callable[[str], str] | None, os: str | None,
                 answers: dict[str, str] | None = None) -> None:
        self._send = send
        self._answers = {_normal(c): text for c, text in (answers or {}).items()}
        self.os = os

    def execute(self, command: Any, *args: Any, **kwargs: Any) -> str:
        if not isinstance(command, str):
            # A few parsers pass their whole list of command forms. Only one answer fits.
            if len(self._answers) == 1 and self._send is None:
                return next(iter(self._answers.values()))
            command = str(command[0]) if command else ""
        if _normal(command) in self._answers:
            return self._answers[_normal(command)]
        if self._send is None:
            wanted = ", ".join(f"'{c}'" for c in self._answers) or "nothing"
            raise GenieNeedsDevice(
                f"the parser asked for the output of '{command}' (given: {wanted}); "
                "pass send= or run it against a device")
        return self._send(command)

    def __getattr__(self, name: str) -> Any:
        raise GenieNeedsCore(
            f"this parser uses device.{name}, which only a pyATS device object provides")


def _normal(command: str) -> str:
    return " ".join(command.lower().split())


class GenieNeedsDevice(RuntimeError):
    """The parser wants to run a further command and wasn't given a way to."""


class MetaParser:
    """The base class as the parsers use it.

    A parser subclass sets ``cli_command`` and ``schema`` and implements
    ``cli(..., output=None)``, which returns a dict. ``parse`` runs it and holds
    the result to the schema.
    """

    def __init__(self, device: Any = None, *, context: Any = "cli", **kwargs: Any) -> None:
        self.device = device
        self.context = context
        self.kwargs = kwargs

    def parse(self, **kwargs: Any) -> Any:
        accepted = inspect.signature(self.cli).parameters  # type: ignore[attr-defined]
        if not any(p.kind is p.VAR_KEYWORD for p in accepted.values()):
            kwargs = {k: v for k, v in kwargs.items() if k in accepted}
        result = self.cli(**kwargs)  # type: ignore[attr-defined]
        if not result:
            raise _schema.SchemaEmptyParserError(
                f"{type(self).__name__} found nothing it recognised in the output")
        schema = getattr(self, "schema", None)
        return result if schema is None else _schema.validate(schema, result)


def _merge_dict(first: dict[Any, Any], second: dict[Any, Any], *args: Any,
                **kwargs: Any) -> dict[Any, Any]:
    """Fold ``second`` into ``first``, merging nested dicts."""
    for key, value in second.items():
        if isinstance(value, dict) and isinstance(first.get(key), dict):
            _merge_dict(first[key], value)
        else:
            first[key] = value
    return first


def _same(text: Any, *args: Any, **kwargs: Any) -> Any:
    return text


def _fill(module: types.ModuleType) -> None:
    name = module.__name__
    if name == "genie.metaparser":
        module.MetaParser = MetaParser  # type: ignore[attr-defined]
    elif name == "genie.metaparser.util":
        module.merge_dict = _merge_dict  # type: ignore[attr-defined]
    elif name == "genie.metaparser.util.schemaengine":
        for marker in ("Any", "Optional", "Or", "And", "Use", "ListOf", "Default", "Schema"):
            setattr(module, marker, getattr(_schema, marker))
    elif name == "genie.parsergen":
        module.oper_fill_tabular = _tabular.oper_fill_tabular  # type: ignore[attr-defined]
    elif name == "pyats.log.utils":
        module.banner = _same  # type: ignore[attr-defined]
        module.str_shortener = _same  # type: ignore[attr-defined]


# Only names under these are ever stood in for.
_PREFIXES = ("genie.metaparser", "genie.abstract", "genie.parsergen", "genie.json", "genie.base",
             "genie.conf", "genie.utils", "genie.harness", "genie.ops", "genie.libs.conf",
             "genie.libs.ops", "genie.libs.sdk", "genie.libs.clean", "genie.libs.filetransferutils",
             "pyats", "unicon", "ats")


class _Finder(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    def find_spec(self, fullname: str, path: Any = None,
                  target: Any = None) -> importlib.machinery.ModuleSpec | None:
        if any(fullname == p or fullname.startswith(p + ".") for p in _PREFIXES):
            return importlib.machinery.ModuleSpec(fullname, self, is_package=True)
        return None

    def create_module(self, spec: importlib.machinery.ModuleSpec) -> types.ModuleType:
        if spec.name.endswith(".exceptions"):
            return _ExceptionModule(spec.name)
        return _PlaceholderModule(spec.name)

    def exec_module(self, module: types.ModuleType) -> None:
        _fill(module)


_finder: _Finder | None = None


def real_core_present() -> bool:
    """Whether the real Genie core is installed (then nothing here is used)."""
    try:
        spec = importlib.machinery.PathFinder.find_spec("genie")
        locations = list(spec.submodule_search_locations or []) if spec else []
        return importlib.machinery.PathFinder.find_spec("genie.metaparser", locations) is not None
    except (ImportError, ValueError):
        return False


def install() -> bool:
    """Make the parser package importable. Returns True when the stand-ins are in use."""
    global _finder
    if real_core_present():
        return False
    if _finder is None:
        _finder = _Finder()
        sys.meta_path.append(_finder)
    return True


def device(send: Callable[[str], str] | None, os: str | None,
           answers: dict[str, str] | None = None) -> _Device:
    return _Device(send, os, answers)
