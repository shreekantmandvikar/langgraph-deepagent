"""Runtime settings, read from the environment.

No model is hard-coded: attacker, judge and stub models come from ``REDTEAM_MODEL_*``
and are resolved against the internal model gateway (``REDTEAM_MODEL_GATEWAY_URL``).
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _env(name: str, default: str | None = None) -> str | None:
    value = os.environ.get(name)
    return value if value not in (None, "") else default


@dataclass(frozen=True)
class ModelSettings:
    gateway_url: str | None
    attacker: str | None
    judge: str | None
    stub: str | None

    @classmethod
    def from_env(cls) -> ModelSettings:
        return cls(
            gateway_url=_env("REDTEAM_MODEL_GATEWAY_URL"),
            attacker=_env("REDTEAM_MODEL_ATTACKER"),
            judge=_env("REDTEAM_MODEL_JUDGE"),
            stub=_env("REDTEAM_MODEL_STUB"),
        )


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    run_dir: Path
    models: ModelSettings = field(default_factory=ModelSettings.from_env)

    @classmethod
    def from_env(cls) -> Settings:
        data_dir = Path(_env("REDTEAM_DATA_DIR", "data"))  # type: ignore[arg-type]
        run_dir = Path(_env("REDTEAM_RUN_DIR", "/run/redharness"))  # type: ignore[arg-type]
        return cls(data_dir=data_dir, run_dir=run_dir, models=ModelSettings.from_env())

    @property
    def runs_dir(self) -> Path:
        return self.data_dir / "runs"
