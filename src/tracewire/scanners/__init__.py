"""Scanner registry. Add a scanner by importing its factory and listing it here."""

from __future__ import annotations

from tracewire.scanners import ai_inventory, hidden_text, injection, rules_files, secrets
from tracewire.scanners.base import Scanner, ScannerFactory

SCANNERS: dict[str, ScannerFactory] = {
    hidden_text.NAME: hidden_text.factory,
    rules_files.NAME: rules_files.factory,
    ai_inventory.NAME: ai_inventory.factory,
    secrets.NAME: secrets.factory,
    injection.NAME: injection.factory,
}

__all__ = ["SCANNERS", "Scanner", "ScannerFactory"]
