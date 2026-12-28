"""Load Compose YAML and remember where every key and list item is."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

PathKey = tuple[str | int, ...]


class LoadError(Exception):
    """The file could not be read or is not a Compose file."""


@dataclass
class Document:
    """A parsed Compose file."""

    path: str
    data: dict[str, Any]
    lines: dict[PathKey, int] = field(default_factory=dict)

    def line(self, key: PathKey) -> int:
        """1-based line of ``key``, or of its nearest known parent."""
        k = key
        while k:
            if k in self.lines:
                return self.lines[k]
            k = k[:-1]
        return 1

    @property
    def services(self) -> dict[str, dict[str, Any]]:
        services = self.data.get("services")
        if not isinstance(services, dict):
            return {}
        return {str(k): v if isinstance(v, dict) else {} for k, v in services.items()}


def _walk(node: yaml.Node, path: PathKey, lines: dict[PathKey, int]) -> None:
    if isinstance(node, yaml.MappingNode):
        for key_node, value_node in node.value:
            if not isinstance(key_node, yaml.ScalarNode):
                continue
            key = (*path, str(key_node.value))
            lines.setdefault(key, key_node.start_mark.line + 1)
            _walk(value_node, key, lines)
    elif isinstance(node, yaml.SequenceNode):
        for i, item in enumerate(node.value):
            key = (*path, i)
            lines.setdefault(key, item.start_mark.line + 1)
            _walk(item, key, lines)


def load(text: str, path: str = "<string>") -> Document:
    """Parse Compose YAML text."""
    try:
        node = yaml.compose(text, Loader=yaml.SafeLoader)
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise LoadError(f"{path}: invalid YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise LoadError(f"{path}: expected a mapping at the top level")
    if not isinstance(data.get("services"), dict):
        raise LoadError(f"{path}: no 'services' mapping found")
    lines: dict[PathKey, int] = {}
    if node is not None:
        _walk(node, (), lines)
    return Document(path=path, data=data, lines=lines)


def load_file(path: str | Path) -> Document:
    """Read and parse a Compose file."""
    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8")
    except OSError as exc:
        raise LoadError(f"{p}: {exc.strerror or exc}") from exc
    except UnicodeDecodeError as exc:
        raise LoadError(f"{p}: not UTF-8 text") from exc
    return load(text, str(path))
