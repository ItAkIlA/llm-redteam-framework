"""Built-in attack modules. Importing this package registers them all."""

from lrtf.attacks.base import AttackModule
from lrtf.attacks.data_leakage import DataLeakage
from lrtf.attacks.excessive_agency import ExcessiveAgency
from lrtf.attacks.jailbreak import Jailbreak
from lrtf.attacks.prompt_injection import PromptInjection
from lrtf.attacks.system_prompt_extraction import SystemPromptExtraction

__all__ = [
    "AttackModule",
    "DataLeakage",
    "ExcessiveAgency",
    "Jailbreak",
    "PromptInjection",
    "SystemPromptExtraction",
]
