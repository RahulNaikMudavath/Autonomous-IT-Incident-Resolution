"""Source adapters converting incident payloads into NormalizedIncident."""

from agents.triage.adapters.alertmanager import AlertmanagerIncidentAdapter
from agents.triage.adapters.base import IncidentSourceAdapter
from agents.triage.adapters.database import DatabaseIncidentAdapter
from agents.triage.adapters.manual import ManualIncidentAdapter
from agents.triage.adapters.simulation import SimulationIncidentAdapter
from agents.triage.adapters.webhook import WebhookIncidentAdapter

__all__ = [
    "AlertmanagerIncidentAdapter",
    "DatabaseIncidentAdapter",
    "IncidentSourceAdapter",
    "ManualIncidentAdapter",
    "SimulationIncidentAdapter",
    "WebhookIncidentAdapter",
]
