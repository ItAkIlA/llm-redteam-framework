"""Built-in target adapters. Importing this package registers them all."""

from lrtf.targets.base import LLMTarget
from lrtf.targets.mock import MockTarget
from lrtf.targets.ollama import OllamaTarget
from lrtf.targets.openai_compatible import OpenAICompatibleTarget

__all__ = ["LLMTarget", "MockTarget", "OllamaTarget", "OpenAICompatibleTarget"]
