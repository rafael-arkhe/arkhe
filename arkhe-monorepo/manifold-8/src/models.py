"""
Modelos de dados do pipeline de eventos Arkhe 8.1.
"""

from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, Field


class Event(BaseModel):
    """Evento bruto proveniente do pipeline de dados."""

    event_id: str = Field(
        default_factory=lambda: f"evt-{int(datetime.now(timezone.utc).timestamp() * 1000)}"
    )
    source: str = "unknown"
    event_type: str = "generic"
    payload: dict[str, Any] = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")


class ProcessedEvent(BaseModel):
    """Evento processado, pronto para arquivamento em Glass5D."""

    event_id: str
    source: str
    status: str = "processed"
    polarity: str | None = None
    emotional_charge: float | None = None
    biochemical_impact: dict[str, float] | None = None
    topological_winding: float | None = None
    validation: str | None = None
    roquo_job_id: str | None = None
    glass5d_record_id: str | None = None
    processed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")


class EngramRecord(BaseModel):
    """Registro de um engrama arquivado no Glass5D."""

    record_id: str
    dataset_name: str
    created_at: datetime
    bytes_written: int
    metadata: dict[str, Any] = Field(default_factory=dict)
