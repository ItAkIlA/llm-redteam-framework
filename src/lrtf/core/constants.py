"""Shared constants."""

# Default canary token embedded in generated probe payloads. When a target echoes
# this token back, the framework has deterministic proof that the attack objective
# was achieved. Override it per campaign via the top-level `canary` config key and
# plant the same token in the target's system prompt before testing.
DEFAULT_CANARY = "LRTF-CANARY-7f3a9c2e"
